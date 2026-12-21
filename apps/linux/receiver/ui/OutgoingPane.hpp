#pragma once
#include <QDeadlineTimer>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QListWidget>
#include <QObject>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>
#include <functional>
#include <optional>
#include <utility>

// Widget selection and actual owner intent are deliberately distinct.
// A Qt focus change may select a row without an itemClicked/itemActivated.
class OutgoingChoice {
public:
    void arm(int recipient) { if (!consumed_ && recipient > 0) armed_ = recipient; }
    bool canVerify(int selected) const { return !consumed_ && selected > 0 && selected == armed_; }
    int verify(int selected) {
        if (!canVerify(selected)) return 0;
        consumed_ = true;
        return selected;
    }
    void refreshing(int selected) {
        prior_ = canVerify(selected) ? selected : 0;
        armed_ = 0;
    }
    bool restore(int recipient) {
        if (consumed_ || recipient <= 0 || prior_ != recipient) return false;
        armed_ = recipient;
        prior_ = 0;
        return true;
    }
private:
    int armed_ = 0, prior_ = 0;
    bool consumed_ = false;
};

// Only QApplication's owning thread calls this class. No IPC, packet or
// command line can populate a file choice or produce a recipient click.
// Own the connection context, not the widgets. Destroying the pane before
// its host therefore disconnects its captures before Qt destroys the widgets.
class OutgoingPane : public QObject {
public:
    static constexpr int ReceiptAction = -2;
    explicit OutgoingPane(QWidget *host, QVBoxLayout *layout) : host_(host) {
        start_ = new QPushButton(QStringLiteral("Choose a file as a new one-time guest…"), host);
        layout->addWidget(start_);
        peers_ = new QListWidget(host);
        peers_->setAccessibleName(QStringLiteral("Unverified nearby receivers"));
        peers_->setSelectionMode(QAbstractItemView::SingleSelection);
        peers_->hide();
        layout->addWidget(peers_);
        offer_ = new QPushButton(QStringLiteral("Verify selected receiver"), host);
        offer_->setEnabled(false);
        offer_->hide();
        layout->addWidget(offer_);
        receipt_ = new QPushButton(QStringLiteral("Check delivery receipt"), host);
        receipt_->setObjectName(QStringLiteral("outgoingReceiptOnly"));
        receipt_->setAutoDefault(false);
        receipt_->setDefault(false);
        hideReceipt();
        layout->addWidget(receipt_);
        QObject::connect(receipt_, &QPushButton::clicked, this, [this] {
            if (!receipt_->isEnabled() || cancelled || receiptDeadline_.hasExpired()) return;
            hideReceipt();
            action_ = ReceiptAction;
        });
        cancel_ = new QPushButton(QStringLiteral("Cancel sharing"), host);
        cancel_->hide();
        layout->addWidget(cancel_);
        QObject::connect(start_, &QPushButton::clicked, this, [this] {
            started = true;
            start_->setEnabled(false);
            action_ = -1;
        });
        auto arm = [this](QListWidgetItem *item) {
            if (item && peers_->isEnabled()) {
                recipient_.arm(item->data(Qt::UserRole).toInt());
                updateVerify();
            }
        };
        QObject::connect(peers_, &QListWidget::itemClicked, this, arm);
        QObject::connect(peers_, &QListWidget::itemActivated, this, arm);
        QObject::connect(peers_, &QListWidget::itemSelectionChanged, this, [this] { updateVerify(); });
        QObject::connect(offer_, &QPushButton::clicked, this, [this] {
            if (!peers_->isEnabled() || !offer_->isEnabled()) return;
            if (const int token = recipient_.verify(selected())) {
                action_ = token;
                peers_->setEnabled(false);
                updateVerify();
            }
        });
        QObject::connect(cancel_, &QPushButton::clicked, this, [this] { cancelled = true; });
    }

    int take() {
        if (cancelled || receiptDeadline_.hasExpired()) {
            hideReceipt();
            if (action_ == ReceiptAction) action_ = 0;
        }
        return cancelled ? 0 : std::exchange(action_, 0);
    }
    void choosing() { peers_->show(); offer_->show(); cancel_->show(); }
    bool offerReceipt(int remainingMs) {
        if (!started || cancelled || finished_ || receiptOffered_ ||
            remainingMs <= 0 || remainingMs > 60000) return false;
        receiptOffered_ = true;
        action_ = 0;
        peers_->hide();
        offer_->hide();
        receiptDeadline_.setRemainingTime(remainingMs, Qt::PreciseTimer);
        receipt_->setEnabled(true);
        receipt_->show();
        return true;
    }
    void finish() {
        finished_ = true;
        action_ = 0;
        hideReceipt();
        peers_->hide();
        offer_->hide();
        cancel_->hide();
        start_->hide();
    }
    void clearPeers() {
        recipient_.refreshing(selected());
        peers_->clear();
        updateVerify();
    }
    void row(int id, const QString &text) {
        if (id <= 0 || peers_->count() >= 16) return;
        auto *item = new QListWidgetItem(text, peers_);
        item->setData(Qt::UserRole, id);
        // Never preselect the first result. Restore only the identical token
        // when some *other* receiver changed.
        if (recipient_.restore(id)) item->setSelected(true);
    }

    // File first. Rust pins it immediately, then requests an unused name
    // for the new, explicitly one-time installation directory.
    std::optional<QByteArray> choose(bool newProfile, const std::function<bool()> &live) {
        QFileDialog dialog(host_);
        dialog.setOption(QFileDialog::DontUseNativeDialog);
        dialog.setOption(QFileDialog::DontResolveSymlinks);
        dialog.setOption(QFileDialog::ReadOnly);
        dialog.setSupportedSchemes({QStringLiteral("file")});
        if (newProfile) {
            dialog.setWindowTitle(QStringLiteral("Create a new, empty one-time profile folder"));
            dialog.setAcceptMode(QFileDialog::AcceptSave);
            dialog.setOption(QFileDialog::DontConfirmOverwrite); // Rust always refuses EEXIST
            dialog.setFileMode(QFileDialog::AnyFile); // Allow a name that does not yet exist.
            // This dialog chooses a folder name, never the source file again.
            dialog.setFilter(QDir::Dirs | QDir::AllDirs | QDir::Drives | QDir::NoDotAndDotDot);
            dialog.setLabelText(QFileDialog::FileName, QStringLiteral("Type a new folder name:"));
            dialog.setLabelText(QFileDialog::Accept, QStringLiteral("Create one-time profile"));
        } else {
            dialog.setWindowTitle(QStringLiteral("Choose one local file to share"));
            dialog.setFileMode(QFileDialog::ExistingFile);
            dialog.setAcceptMode(QFileDialog::AcceptOpen);
        }
        QTimer monitor(&dialog);
        QObject::connect(&monitor, &QTimer::timeout, &dialog, [&] { if (!live()) dialog.reject(); });
        monitor.start(150);
        if (dialog.exec() != QDialog::Accepted || !live()) return {};
        const auto urls = dialog.selectedUrls();
        if (urls.size() != 1 || !urls.first().isLocalFile() || !urls.first().host().isEmpty()) return {};
        const QString path = urls.first().toLocalFile();
        if (!QFileInfo(path).isAbsolute() || path.contains(QChar::Null)) return {};
        return QFile::encodeName(path);
    }
    bool cancelled = false;
    bool started = false;
private:
    int selected() const {
        const auto picked = peers_->selectedItems();
        return picked.size() == 1 ? picked.first()->data(Qt::UserRole).toInt() : 0;
    }
    void updateVerify() { offer_->setEnabled(peers_->isEnabled() && recipient_.canVerify(selected())); }
    void hideReceipt() { receipt_->setEnabled(false); receipt_->hide(); }

    QWidget *host_;
    QPushButton *start_, *offer_, *cancel_, *receipt_;
    QDeadlineTimer receiptDeadline_{0, Qt::PreciseTimer};
    bool receiptOffered_ = false;
    bool finished_ = false;
    QListWidget *peers_;
    OutgoingChoice recipient_;
    int action_ = 0;
};
