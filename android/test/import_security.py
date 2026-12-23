#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

import pathlib
import unittest
import xml.etree.ElementTree as ET


MAIN = pathlib.Path(__file__).resolve().parents[1] / "app/src/main"
ANDROID = "{http://schemas.android.com/apk/res/android}"


class ImportSecurity(unittest.TestCase):
    def test_platform_cannot_dispatch_secret_link_by_scheme(self):
        manifest = ET.parse(MAIN / "AndroidManifest.xml")
        for activity in manifest.findall(".//activity") + manifest.findall(".//activity-alias"):
            for data in activity.findall("intent-filter/data"):
                self.assertNotEqual(data.get(ANDROID + "scheme"), "pipe")

    def test_pending_import_is_absent_from_saved_activity_state(self):
        activity = (MAIN / "java/io/pipe/app/MainActivity.kt").read_text()
        save = activity.split("override fun onSaveInstanceState", 1)[1].split("\n    }", 1)[0]
        self.assertNotIn("pendingLink", save)
        self.assertNotIn('savedInstanceState.getString("link")', activity)

    def test_device_link_activity_enforces_secure_boundary_and_clipboard_policy(self):
        manifest = ET.parse(MAIN / "AndroidManifest.xml")
        device_link_entries = [
            a for a in manifest.findall(".//activity")
            if a.get(ANDROID + "name") == ".DeviceLinkActivity"
        ]
        self.assertEqual(len(device_link_entries), 1)
        self.assertEqual(device_link_entries[0].get(ANDROID + "exported"), "false")

        source = (MAIN / "java/io/pipe/app/DeviceLinkActivity.kt").read_text()
        self.assertFalse(".setPrimaryClip(" in source)
        self.assertIn("SecretClipboard.supported", source)
        on_create = source.split("override fun onCreate(", 1)[1].split("\n    }", 1)[0]
        self.assertLess(
            on_create.index("WindowManager.LayoutParams.FLAG_SECURE"),
            on_create.index("setContentView("),
        )
        self.assertIn("hideSecret()", source)

    def test_other_views_do_not_render_or_fetch_device_link_secrets(self):
        for rel in (
            "MainActivity.kt",
            "HomeView.kt",
            "ProfilesView.kt",
            "ProfileDetailView.kt",
            "RoutingView.kt",
            "SettingsView.kt",
            "UpdatesView.kt",
        ):
            content = (MAIN / "java/io/pipe/app" / rel).read_text()
            self.assertNotIn("Mobile.linkDetails(", content, rel)
            self.assertNotIn(".setPrimaryClip(", content, rel)
            self.assertNotIn("SecretClipboard.copy(", content, rel)

    def test_stores_use_exclusive_file_locks_and_service_avoids_calling_uid_in_onbind(self):
        stores = (MAIN / "java/io/pipe/app/Stores.kt").read_text()
        self.assertNotIn("shared = true", stores)
        self.assertNotIn("lock(0L, Long.MAX_VALUE, true)", stores)
        self.assertNotIn("cachedState", stores)

        service = (MAIN / "java/io/pipe/app/PipeVpnService.kt").read_text()
        self.assertNotIn("Binder.getCallingUid()", service)

    def test_disconnect_guard_authorization_and_replacement_conflict_invariants(self):
        service = (MAIN / "java/io/pipe/app/PipeVpnService.kt").read_text()
        self.assertIn("FLAG_ALLOW_RELEASE_BLOCKED_GUARD", service)
        self.assertIn("FLAG_REQUIRE_APPLIED_MATCH", service)
        self.assertIn("if (blocked && !allowReleaseBlockedGuard)", service)

        stores = (MAIN / "java/io/pipe/app/Stores.kt").read_text()
        self.assertIn('conflict = "Replacement in progress"', stores)
        self.assertIn("isCredentialBearingRelay", stores)
        self.assertIn("Mobile.containsSecret(link, clean)", stores)

        device_link = (MAIN / "java/io/pipe/app/DeviceLinkActivity.kt").read_text()
        self.assertIn("VpnCoordinator.hasAuthoritativeStatus", device_link)
        self.assertIn("VpnControl.PHASE_UNKNOWN", device_link)

        coordinator = (MAIN / "java/io/pipe/app/VpnCoordinator.kt").read_text()
        self.assertIn("hasActiveTransactionsLocked()", coordinator)
        self.assertIn("createBindingMessenger(", coordinator)
        self.assertIn("dispatchedConnGen", coordinator)


if __name__ == "__main__":
    unittest.main()
