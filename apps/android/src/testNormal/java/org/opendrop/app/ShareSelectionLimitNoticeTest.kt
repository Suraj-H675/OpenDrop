package org.opendrop.app

import org.junit.Assert.*
import org.junit.Test

/** Sender-facing messages are derived from typed local policy, never provider text. */
class ShareSelectionLimitNoticeTest {
    @Test fun safelyDistinguishesTheTwoExistingSelectionLimits() {
        assertEquals("Choose up to 16 files at a time, then share again.",
            shareSelectionFailureNotice(ShareSelectionOverLimit(ShareSelectionLimit.ItemCount)))
        assertEquals("One selected file is over OpenDrop’s 64 MiB limit. Choose a smaller file and share again.",
            shareSelectionFailureNotice(ShareSelectionOverLimit(ShareSelectionLimit.FileSize)))
    }

    @Test fun providerErrorsAndNestedFailuresNeverBecomeTypedLimitClaims() {
        val fakeProvider = IllegalArgumentException("File exceeds 64 MiB, private provider detail")
        val wrapped = IllegalStateException(
            "private provider detail", ShareSelectionOverLimit(ShareSelectionLimit.FileSize))
        for (failure in listOf(fakeProvider, wrapped, SecurityException("private provider detail"))) {
            val notice = shareSelectionFailureNotice(failure)
            assertEquals("This share could not be opened: missing/revoked grant or unsupported content.", notice)
            assertFalse(notice.contains("private provider detail"))
        }
    }
}
