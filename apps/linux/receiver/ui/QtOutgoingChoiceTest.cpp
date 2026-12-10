#include "OutgoingPane.hpp"

// Uses production choice state without a QApplication, window, desktop
// session or network. Explicit checks stay enabled with NDEBUG.
int main() {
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
    return 0;
}
