#include "OutgoingPane.hpp"
#include <QApplication>
#include <QCoreApplication>
#include <QKeyEvent>
#include <chrono>
#include <thread>

// Uses production choice state and an offscreen widget only, without a
// desktop session, native owner grant or network. Checks stay on with NDEBUG.
int main(int argc, char **argv) {
    OutgoingChoice choice;
    // A widget-selected first row is not an owner action.
    if (choice.canVerify(1) || choice.verify(1)) return 1;
    choice.arm(3);
    if (!choice.canVerify(3) || choice.verify(1)) return 2;
    choice.refreshing(3);
    if (choice.canVerify(3) || choice.restore(1) || !choice.restore(3)) return 3;
    if (choice.verify(1) || choice.verify(3) != 3 || choice.verify(3)) return 4;
    choice.arm(4);
    if (choice.verify(4)) return 5;

    OutgoingChoice expired;
    expired.arm(11);
    expired.refreshing(11);
    // The list may show the same receiver description, but with a new token.
    if (expired.restore(12)) return 6;
    expired.refreshing(12);
    if (expired.restore(11) || expired.verify(11)) return 7;
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    QWidget host;
    auto *layout = new QVBoxLayout(&host);
    OutgoingPane pane(&host, layout);
    auto *receipt = host.findChild<QPushButton *>("outgoingReceiptOnly");
    auto *start = host.findChild<QPushButton *>();
    if (!receipt || !start || start == receipt || receipt->isEnabled() ||
        !receipt->isHidden() || pane.offerReceipt(1000)) return 8;
    receipt->click();
    if (pane.take() != 0) return 9;
    start->click();
    if (pane.take() != -1) return 10;
    pane.choosing();
    if (pane.offerReceipt(0) || !pane.offerReceipt(1000) || receipt->isHidden() ||
        !receipt->isEnabled() || receipt->autoDefault() || receipt->isDefault()) return 11;
    // Arming, focus and Return outside an explicit button gesture cannot
    // generate a receipt command.
    receipt->setFocus();
    QKeyEvent ret(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier);
    QCoreApplication::sendEvent(receipt, &ret);
    if (pane.take() != 0) return 12;
    receipt->click();
    receipt->click();
    if (pane.take() != OutgoingPane::ReceiptAction || pane.take() != 0 ||
        !receipt->isHidden() || pane.offerReceipt(1000)) return 13;
    pane.finish();
    if (pane.offerReceipt(1000)) return 14;

    for (int invalidation = 0; invalidation < 3; ++invalidation) {
        QWidget separate;
        auto *column = new QVBoxLayout(&separate);
        OutgoingPane attempt(&separate, column);
        auto *action = separate.findChild<QPushButton *>("outgoingReceiptOnly");
        separate.findChild<QPushButton *>()->click();
        if (attempt.take() != -1 || !attempt.offerReceipt(invalidation == 0 ? 15 : 1000)) return 15;
        action->click(); // revoke/expiry after click, before delivery to Rust
        if (invalidation == 0) std::this_thread::sleep_for(std::chrono::milliseconds(30));
        if (invalidation == 1) attempt.cancelled = true;
        if (invalidation == 2) attempt.finish();
        if (attempt.take() != 0 || action->isEnabled() ||
            !action->isHidden() || attempt.offerReceipt(1000)) return 16;
    }
    return 0;
}
