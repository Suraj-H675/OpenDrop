#include "IncomingOfferDialog.hpp"
#include "OutgoingPane.hpp"
#include <systemd/sd-bus.h>

#include <QApplication>
#include <QDialog>
#include <QCoreApplication>
#include <QGuiApplication>
#include <QThread>
#include <QTimer>
#include <QByteArray>
#include <QEventLoop>
#include <QPushButton>
#include <QLabel>
#include <QVBoxLayout>
#include <QWidget>

#include <systemd/sd-login.h>
#include <sys/types.h>
#include <unistd.h>

#include <cstdlib>
#include <cstddef>
#include <cstring>
#include <optional>
#include <atomic>
#include <csignal>
#include <memory>
#include <string>
#include <utility>

namespace {

std::unique_ptr<QApplication> foregroundApp;
std::unique_ptr<QWidget> foregroundWindow;
std::unique_ptr<OutgoingPane> outgoing;
QLabel *foregroundStatus = nullptr;
QLabel *guestVisibilityExplanation = nullptr;
std::atomic<bool> foregroundStop{false};
std::atomic<int> pendingGuestVisibilityAction{0};
QPushButton *guestVisibilityButton = nullptr;
QPushButton *guestVisibilityOffButton = nullptr;
volatile std::sig_atomic_t caughtShutdownSignal = 0;

void foreground_signal(int) {
    caughtShutdownSignal = 1;
}

// This is a sanity check on the owner desktop process, NOT cryptographic
// proof of physical presence. A same-UID malicious process can compromise
// the trusted app process by other means; no network peer can reach this
// function through the existing OpenDrop protocol or public IPC.
struct OwnerSession {
    std::string name;
    std::string seat;
    uid_t uid;
};

std::optional<OwnerSession> currentOwnerSession() {
    char *sessionName = nullptr;
    if (sd_pid_get_session(0, &sessionName) < 0 || !sessionName) {
        std::free(sessionName);
        return std::nullopt;
    }
    const std::string name(sessionName);
    std::free(sessionName);

    if (sd_session_is_active(name.c_str()) != 1) {
        return std::nullopt;
    }
    uid_t uid = 0;
    if (sd_session_get_uid(name.c_str(), &uid) < 0 || uid != geteuid()) {
        return std::nullopt;
    }
    char *sessionType = nullptr;
    if (sd_session_get_type(name.c_str(), &sessionType) < 0 || !sessionType) {
        return std::nullopt;
    }
    const std::string type(sessionType);
    std::free(sessionType);
    if (type != "wayland" && type != "x11") {
        return std::nullopt;
    }
    char *seat = nullptr;
    if (sd_session_get_seat(name.c_str(), &seat) < 0 || !seat) {
        return std::nullopt;
    }
    const std::string ownerSeat(seat);
    std::free(seat);
    if (ownerSeat.empty()) {
        return std::nullopt;
    }
    return OwnerSession{name, ownerSeat, uid};
}

// A real local logind session alone is not sufficient: an offscreen/test
// platform must never enable the guest admission widget.
bool supportedOwnerDisplay() {
    const auto platform = QGuiApplication::platformName();
    return platform == QStringLiteral("wayland") || platform == QStringLiteral("xcb");
}

// Device lock must not turn a foreground one-time grant into unattended
// operation. Query logind's LockedHint on this process's own session. If
// the system does not expose it, sending fails closed.
std::optional<OwnerSession> outgoingOwner;
struct SenderBus {
    sd_bus *bus = nullptr;
    ~SenderBus() { sd_bus_unref(bus); }
};
bool outgoingUnlocked() {
    static SenderBus handle;
    if (!handle.bus) {
        if (sd_bus_open_system(&handle.bus) < 0) return false;
        if (sd_bus_set_method_call_timeout(handle.bus, 150000) < 0) {
            handle.bus = sd_bus_unref(handle.bus);
            return false;
        }
    }
    int locked = 1, preparingForSleep = 1;
    return sd_bus_get_property_trivial(handle.bus, "org.freedesktop.login1",
        "/org/freedesktop/login1/session/self", "org.freedesktop.login1.Session",
        "LockedHint", nullptr, SD_BUS_TYPE_BOOLEAN, &locked) >= 0 && !locked &&
        sd_bus_get_property_trivial(handle.bus, "org.freedesktop.login1",
        "/org/freedesktop/login1", "org.freedesktop.login1.Manager",
        "PreparingForSleep", nullptr, SD_BUS_TYPE_BOOLEAN, &preparingForSleep) >= 0 &&
        !preparingForSleep;
}
bool outgoingOwnerLive() {
    if (!foregroundApp || !outgoing || !foregroundWindow || !foregroundWindow->isVisible() ||
        foregroundWindow->isMinimized() || caughtShutdownSignal || outgoing->cancelled ||
        (outgoing->started && QGuiApplication::applicationState() != Qt::ApplicationActive) ||
        foregroundStop.load(std::memory_order_acquire) || !supportedOwnerDisplay() ||
        QThread::currentThread() != foregroundApp->thread()) return false;
    const auto now = currentOwnerSession();
    return outgoingOwner && now && now->name == outgoingOwner->name &&
        now->uid == outgoingOwner->uid && now->seat == outgoingOwner->seat && outgoingUnlocked();
}

QString nearbyGuestIdleText(const QString &buttonLabel, const QString &disclosure) {
    const auto hint =
        QStringLiteral("Select “%1” to receive one nearby share. Every file still needs approval.")
            .arg(buttonLabel);
    return disclosure.isEmpty() ? hint : disclosure + QStringLiteral("\n") + hint;
}

void updateGuestVisibilityControls(bool available) {
    auto *app = qobject_cast<QApplication *>(QCoreApplication::instance());
    if (!app || QThread::currentThread() != app->thread()) {
        return;
    }
    const bool ownerSessionAvailable =
        supportedOwnerDisplay() && currentOwnerSession().has_value();
    const bool enabled = available && ownerSessionAvailable;
    if (guestVisibilityButton) {
        guestVisibilityButton->setEnabled(enabled);
    }
    if (guestVisibilityOffButton) {
        guestVisibilityOffButton->setEnabled(enabled);
    }
    if (guestVisibilityExplanation) {
        if (available && !ownerSessionAvailable) {
            guestVisibilityExplanation->setText(QStringLiteral(
                "Guest requests require this user's active local Wayland or X11 desktop session."));
            guestVisibilityExplanation->show();
        } else {
            guestVisibilityExplanation->clear();
            guestVisibilityExplanation->hide();
        }
    }
    if (!available) {
        pendingGuestVisibilityAction.store(0, std::memory_order_release);
    }
}

} // namespace

// A visible owner-controlled foreground window remains alive outside modal
// approvals. It registers no D-Bus endpoint or remote click capability.
static int startForeground(bool sending) noexcept {
    try {
        if (QCoreApplication::instance()) {
            return -1;
        }
        static int argc = 1;
        static char name[] = "opendrop-linux-receiver";
        static char *argv[] = {name, nullptr};
        foregroundApp = std::make_unique<QApplication>(argc, argv);
        foregroundApp->setQuitOnLastWindowClosed(false);
        foregroundStop.store(false, std::memory_order_release);
        pendingGuestVisibilityAction.store(0, std::memory_order_release);
        caughtShutdownSignal = 0;
        std::signal(SIGINT, foreground_signal);
        std::signal(SIGTERM, foreground_signal);
        foregroundWindow = std::make_unique<QWidget>();
        foregroundWindow->setWindowTitle(sending ? QStringLiteral("OpenDrop — Send a file") : QStringLiteral("OpenDrop — Receiving"));
        foregroundWindow->setMinimumWidth(430);
        auto *layout = new QVBoxLayout(foregroundWindow.get());
        foregroundStatus = new QLabel(
            sending ? QStringLiteral("Protected sharing is the default. This sender does not yet support a protected profile. "
               "If you have no protected identity and want a separate one-time profile, choose one file below. "
               "You will name a new empty folder; it stays on disk, but the key does not. "
               "No saved trust or receipt recovery after closing. An existing or locked profile cannot be used here.")
                : QStringLiteral("Waiting for a previously paired device."), foregroundWindow.get());
        foregroundStatus->setObjectName(QStringLiteral("foregroundStatus"));
        foregroundStatus->setTextFormat(Qt::PlainText);
        foregroundStatus->setWordWrap(true);
        layout->addWidget(foregroundStatus);
        if (sending) {
            outgoingOwner = currentOwnerSession();
            outgoing = std::make_unique<OutgoingPane>(foregroundWindow.get(), layout);
            // Latch even brief backgrounding, rather than allowing a quick
            // return of focus to resurrect the owner's former grant.
            QObject::connect(foregroundApp.get(), &QGuiApplication::applicationStateChanged,
                             foregroundWindow.get(), [](Qt::ApplicationState state) {
                if (outgoing && outgoing->started && state != Qt::ApplicationActive) {
                    outgoing->cancelled = true;
                }
            });
        } else {
            guestVisibilityButton = new QPushButton(
                QStringLiteral("Allow guest requests for 10 minutes"), foregroundWindow.get());
            guestVisibilityButton->setEnabled(false);
            layout->addWidget(guestVisibilityButton);
            QObject::connect(guestVisibilityButton, &QPushButton::clicked,
                             foregroundWindow.get(), []() {
                // This state only records a genuine local widget event.
                // Rust decides whether the admission policy may be opened.
                pendingGuestVisibilityAction.store(1, std::memory_order_release);
            });
            guestVisibilityOffButton = new QPushButton(
                QStringLiteral("Stop guest requests"), foregroundWindow.get());
            guestVisibilityOffButton->setEnabled(false);
            layout->addWidget(guestVisibilityOffButton);
            guestVisibilityExplanation = new QLabel(foregroundWindow.get());
            guestVisibilityExplanation->setObjectName(QStringLiteral("guestVisibilityExplanation"));
            guestVisibilityExplanation->setTextFormat(Qt::PlainText);
            guestVisibilityExplanation->setWordWrap(true);
            guestVisibilityExplanation->hide();
            layout->addWidget(guestVisibilityExplanation);
            QObject::connect(guestVisibilityOffButton, &QPushButton::clicked,
                             foregroundWindow.get(), []() {
                pendingGuestVisibilityAction.store(2, std::memory_order_release);
            });
        }
        auto *stop = new QPushButton(sending ? QStringLiteral("Close") : QStringLiteral("Stop receiving"), foregroundWindow.get());
        layout->addWidget(stop);
        QObject::connect(stop, &QPushButton::clicked, foregroundWindow.get(), []() {
            foregroundStop.store(true, std::memory_order_release);
        });
        QObject::connect(foregroundApp.get(), &QGuiApplication::lastWindowClosed,
                         []() { foregroundStop.store(true, std::memory_order_release); });
        foregroundWindow->show();
        return 1;
    } catch (...) {
        foregroundStop.store(true, std::memory_order_release);
        return -1;
    }
}

extern "C" int opendrop_qt_foreground_start() noexcept { return startForeground(false); }
extern "C" int opendrop_qt_outgoing_start() noexcept { return startForeground(true); }
extern "C" int opendrop_qt_outgoing_live() noexcept {
    try { return outgoingOwnerLive() ? 1 : 0; } catch (...) { return 0; }
}
extern "C" int opendrop_qt_outgoing_action() noexcept {
    try { return outgoingOwnerLive() ? outgoing->take() : 0; } catch (...) { return 0; }
}
extern "C" int opendrop_qt_outgoing_receipt(int remainingMs) noexcept {
    try { return outgoingOwnerLive() && outgoing->offerReceipt(remainingMs) ? 1 : 0; }
    catch (...) { foregroundStop.store(true); return 0; }
}
extern "C" int opendrop_qt_outgoing_path(int profile, char *out, size_t len) noexcept {
    try {
        if (!out || !outgoingOwnerLive()) return 0;
        auto b = outgoing->choose(profile == 1, [] { return outgoingOwnerLive(); });
        if (!b || b->isEmpty() || b->contains('\0') || static_cast<size_t>(b->size()) >= len) return 0;
        std::memcpy(out, b->constData(), b->size()); out[b->size()] = '\0';
        return 1;
    } catch (...) { return 0; }
}
extern "C" void opendrop_qt_outgoing_stage(int choosing) noexcept {
    try { if (outgoing) { if (choosing == 1) outgoing->choosing(); else outgoing->finish(); } }
    catch (...) { foregroundStop.store(true); }
}
extern "C" void opendrop_qt_outgoing_clear_peers() noexcept {
    try { if (outgoing) outgoing->clearPeers(); } catch (...) { foregroundStop.store(true); }
}
extern "C" void opendrop_qt_outgoing_row(int id, const char *label) noexcept {
    try { if (outgoing && label) outgoing->row(id, QString::fromUtf8(label)); } catch (...) { foregroundStop.store(true); }
}

extern "C" int opendrop_qt_foreground_stop_requested() noexcept {
    return (caughtShutdownSignal != 0 || foregroundStop.load(std::memory_order_acquire)) ? 1 : 0;
}

extern "C" void opendrop_qt_foreground_poll() noexcept {
    try {
        if (foregroundApp) {
            if (caughtShutdownSignal != 0) {
                foregroundStop.store(true, std::memory_order_release);
            }
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        }
    } catch (...) {
        foregroundStop.store(true, std::memory_order_release);
    }
}

extern "C" void opendrop_qt_nearby_guest_idle(const char *disclosure) noexcept {
    try {
        if (foregroundStatus && foregroundApp && guestVisibilityButton &&
            QThread::currentThread() == foregroundApp->thread() &&
            guestVisibilityButton->isEnabled()) {
            foregroundStatus->setText(nearbyGuestIdleText(
                guestVisibilityButton->text(), disclosure ? QString::fromUtf8(disclosure) : QString()));
        }
    } catch (...) {
        // The existing one-time disclosure and owner controls remain unchanged.
    }
}

extern "C" void opendrop_qt_foreground_status(const char *message) noexcept {
    try {
        if (foregroundStatus && foregroundApp &&
            QThread::currentThread() == foregroundApp->thread() && message) {
            foregroundStatus->setText(QString::fromUtf8(message));
        }
    } catch (...) {
        foregroundStop.store(true, std::memory_order_release);
    }
}

extern "C" void opendrop_qt_foreground_shutdown() noexcept {
    foregroundStatus = nullptr;
    guestVisibilityButton = nullptr;
    guestVisibilityOffButton = nullptr;
    guestVisibilityExplanation = nullptr;
    pendingGuestVisibilityAction.store(0, std::memory_order_release);
    outgoing.reset();
    outgoingOwner.reset();
    foregroundWindow.reset();
    foregroundApp.reset();
}

// Only the QApplication thread may consume the native button action.
// A packet, IPC message, CLI argument or other application thread cannot
// manufacture the owner action used to open Everyone visibility.
extern "C" int opendrop_qt_take_guest_visibility_action() noexcept {
    try {
        auto *app = qobject_cast<QApplication *>(QCoreApplication::instance());
        if (!app || QThread::currentThread() != app->thread() ||
            foregroundStop.load(std::memory_order_acquire)) {
            return -1;
        }
        if (!supportedOwnerDisplay() || !currentOwnerSession()) {
            pendingGuestVisibilityAction.store(0, std::memory_order_release);
            updateGuestVisibilityControls(true);
            return -1;
        }
        return pendingGuestVisibilityAction.exchange(0, std::memory_order_acq_rel);
    } catch (...) {
        return -1;
    }
}

extern "C" void opendrop_qt_guest_visibility_available(int available) noexcept {
    try {
        updateGuestVisibilityControls(available == 1);
    } catch (...) {
        foregroundStop.store(true, std::memory_order_release);
    }
}

// A second, independent owner-operated dialog. It returns only an event
// result; Rust alone constructs the typed authorization capability.
extern "C" int opendrop_qt_present_guest_sas(
    const char *code,
    const char *fingerprint,
    int (*transportStillActive)(const void *),
    const void *transportContext) noexcept {
    try {
        if (!code || !fingerprint || !transportStillActive || !transportContext) {
            return -1;
        }
        auto *app = qobject_cast<QApplication *>(QCoreApplication::instance());
        if (!app || QThread::currentThread() != app->thread() ||
            (QGuiApplication::platformName() != QStringLiteral("wayland") &&
             QGuiApplication::platformName() != QStringLiteral("xcb"))) {
            return -1;
        }
        const auto before = currentOwnerSession();
        if (!before) {
            return -1;
        }
        const QString codeText = QString::fromUtf8(code);
        if (codeText.size() != 11 || codeText[5] != QChar('-')) {
            return -1;
        }
        for (int i = 0; i < codeText.size(); ++i) {
            if (i != 5 && (codeText[i] < QChar('0') || codeText[i] > QChar('9'))) {
                return -1;
            }
        }
        QDialog dialog;
        dialog.setWindowTitle(QStringLiteral("Verify nearby device"));
        auto *layout = new QVBoxLayout(&dialog);
        auto *instructions = new QLabel(
            QStringLiteral("Compare this code with the other device. "
                           "Only continue if every digit matches."), &dialog);
        instructions->setTextFormat(Qt::PlainText);
        instructions->setWordWrap(true);
        layout->addWidget(instructions);
        auto *sas = new QLabel(codeText, &dialog);
        sas->setTextFormat(Qt::PlainText);
        sas->setTextInteractionFlags(Qt::TextSelectableByMouse);
        sas->setAlignment(Qt::AlignCenter);
        layout->addWidget(sas);
        auto *peer = new QLabel(QStringLiteral("Device key: ") +
                                    QString::fromUtf8(fingerprint), &dialog);
        peer->setTextFormat(Qt::PlainText);
        peer->setWordWrap(true);
        layout->addWidget(peer);
        auto *match = new QPushButton(QStringLiteral("Codes match"), &dialog);
        auto *mismatch = new QPushButton(QStringLiteral("Different codes"), &dialog);
        layout->addWidget(match);
        layout->addWidget(mismatch);
        bool matchedFromButton = false;
        QObject::connect(match, &QPushButton::clicked, &dialog, [&]() {
            if (dialog.isVisible()) {
                matchedFromButton = true;
                dialog.accept();
            }
        });
        QObject::connect(mismatch, &QPushButton::clicked,
                         &dialog, &QDialog::reject);
        QTimer watch(&dialog);
        QObject::connect(&watch, &QTimer::timeout, &dialog, [&]() {
            if ((outgoing && !outgoingOwnerLive()) || caughtShutdownSignal != 0 ||
                foregroundStop.load(std::memory_order_acquire) ||
                transportStillActive(transportContext) != 1) {
                dialog.reject();
            }
        });
        watch.start(150);
        QTimer::singleShot(120000, &dialog, &QDialog::reject);
        if (dialog.exec() != QDialog::Accepted || !matchedFromButton ||
            (outgoing && !outgoingOwnerLive()) ||
            transportStillActive(transportContext) != 1) {
            return 0;
        }
        const auto after = currentOwnerSession();
        return after && after->name == before->name &&
               after->seat == before->seat && after->uid == before->uid ? 1 : -1;
    } catch (...) {
        return -1;
    }
}

// THIS IS NOT A CONSENT TICKET ISSUER. Only core Rust can create a ticket.
// ABI is intentionally value-only, with no pointer to AuthenticatedSession,
// exporter secrets, journal, Qt callbacks or privileged native capabilities.
//  1 = owner used the dialog's Accept button with a destination
//  0 = declined/dismissed/timed out
// -1 = wrong process/session/GUI thread/invalid destination
extern "C" int opendrop_qt_present_owner_consent(
    const char *claimedDevice,
    const char *peerFingerprint,
    const char *transferId,
    const char *fileName,
    const char *fileSha256,
    unsigned long long byteCount,
    const char *initialDestination,
    int (*pinOwnerDirectory)(void *, const char *, size_t),
    void *pinContext,
    int (*transportStillActive)(const void *),
    const void *transportContext,
    char *destinationOut,
    size_t destinationCapacity) noexcept {
    try {
        if (!claimedDevice || !peerFingerprint || !transferId ||
            !fileName || !fileSha256 || !initialDestination ||
            !pinOwnerDirectory || !pinContext ||
            !transportStillActive || !transportContext ||
            !destinationOut || destinationCapacity < 2) {
            return -1;
        }
        auto *app = qobject_cast<QApplication *>(QCoreApplication::instance());
        if (!app || QThread::currentThread() != app->thread()) {
            return -1;
        }
        const auto platform = QGuiApplication::platformName();
        if (platform != QStringLiteral("wayland") &&
            platform != QStringLiteral("xcb")) {
            return -1;
        }
        const auto before = currentOwnerSession();
        if (!before) {
            return -1;
        }
        opendrop::IncomingOfferView details{
            QString::fromUtf8(claimedDevice),
            QString::fromUtf8(peerFingerprint),
            QString::fromUtf8(transferId),
            QString::fromUtf8(fileName),
            QString::fromUtf8(fileSha256),
            byteCount,
            QString::fromUtf8(initialDestination)
        };
        opendrop::IncomingOfferDialog dialog(std::move(details));
        QTimer transportWatch(&dialog);
        QObject::connect(&transportWatch, &QTimer::timeout, &dialog, [&dialog,
            transportStillActive, transportContext]() {
            if (caughtShutdownSignal != 0 ||
                foregroundStop.load(std::memory_order_acquire) ||
                transportStillActive(transportContext) != 1) {
                dialog.reject();
            }
        });
        transportWatch.start(150);
        dialog.setLocalDirectoryPin([pinOwnerDirectory, pinContext](
                                        const QString &selected) {
            const QByteArray bytes = selected.toUtf8();
            if (bytes.isEmpty() || bytes.size() > 4096 ||
                bytes.contains('\0')) {
                return false;
            }
            // This callback may ONLY pin and validate an owner directory.
            // No approval capability is issued from the C++ widget.
            return pinOwnerDirectory(
                       pinContext, bytes.constData(),
                       static_cast<size_t>(bytes.size())) == 1;
        });
        if (dialog.exec() != QDialog::Accepted) {
            return 0;
        }
        const auto after = currentOwnerSession();
        if (!after || before->name != after->name ||
            before->seat != after->seat || before->uid != after->uid) {
            return -1;
        }
        // selectedDirectoryAfterAcceptance returns empty on reject, timer,
        // or programmatic QDialog::accept() without its local button handler.
        const auto destination = dialog.selectedDirectoryAfterAcceptance();
        if (destination.isEmpty()) {
            return -1;
        }
        const QByteArray bytes = destination.toUtf8();
        if (bytes.isEmpty() ||
            static_cast<size_t>(bytes.size()) >= destinationCapacity ||
            bytes.contains('\0')) {
            return -1;
        }
        std::memcpy(destinationOut, bytes.constData(),
                    static_cast<size_t>(bytes.size()));
        destinationOut[bytes.size()] = '\0';
        return 1;
    } catch (...) {
        return -1;
    }
}
