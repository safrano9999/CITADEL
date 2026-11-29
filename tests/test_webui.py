import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import webui


class WebUiScanBoundaryTests(unittest.TestCase):
    def test_backgrounds_use_only_public_image_files_and_encode_names(self):
        with TemporaryDirectory() as tmp, patch.object(webui.core, "DATA_DIR", Path(tmp)), patch.object(webui.core, "BASE_DIR", Path(tmp)):
            self.assertIsNone(webui.dashboard_background())
            folder = Path(tmp) / "backgrounds"
            folder.mkdir()
            for name in ("one.png", "photo '2'.JPEG", "notes.txt", ".hidden.png"):
                (folder / name).touch()
            (folder / "alias.png").symlink_to(folder / "notes.txt")
            (folder / "directory.png").mkdir()
            with patch.object(webui.secrets, "choice", return_value="photo '2'.JPEG") as choose:
                self.assertEqual(webui.dashboard_background(), "/backgrounds/photo%20%272%27.JPEG")
                self.assertCountEqual(choose.call_args.args[0], ["one.png", "photo '2'.JPEG"])
            self.assertEqual(webui.background_file("one.png").path, folder / "one.png")
            for name in (".hidden.png", "alias.png", "../one.png", "notes.txt", "missing.png"):
                with self.subTest(name=name), self.assertRaises(webui.HTTPException) as err:
                    webui.background_file(name)
                self.assertEqual(err.exception.status_code, 404)

    def test_scan_endpoint_is_not_exposed(self):
        paths = {route.path for route in webui.app.routes}
        self.assertNotIn("/api/scan", paths)

    def test_template_contains_no_scan_request(self):
        template = Path(webui.__file__).resolve().parent / "templates" / "index.html"
        contents = template.read_text(encoding="utf-8")
        self.assertNotIn("/api/scan", contents)
        self.assertNotIn("SAVE &amp; SCAN", contents)

    def test_hidden_controls_cannot_be_overridden_by_component_display(self):
        stylesheet = Path(webui.__file__).resolve().parent / "assets" / "style.css"
        contents = stylesheet.read_text(encoding="utf-8")
        self.assertIn("[hidden]", contents)
        self.assertIn("display: none !important", contents)

    def test_html_templates_autoescape_dynamic_values(self):
        rendered = webui._jinja.from_string("{{ value }}").render(
            value='<script>alert("xss")</script>',
        )
        self.assertNotIn("<script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)

    def test_mobile_tiles_keep_fluid_columns_and_single_column_editors(self):
        stylesheet = Path(webui.__file__).resolve().parent / "assets" / "style.css"
        css = stylesheet.read_text()
        mobile = css.split("@media (max-width: 760px)", 1)[1]
        self.assertRegex(css, r"\.grid\s*\{[^}]*grid-template-columns:\s*repeat\(auto-fill, minmax\(min\(170px, 100%\), 1fr\)\)")
        self.assertRegex(mobile, r"\.tile\.cloudflare-editing\s*\{[^}]*grid-column:\s*auto")

    def test_mobile_header_matches_content_gutters(self):
        stylesheet = Path(webui.__file__).resolve().parent / "assets" / "style.css"
        mobile = stylesheet.read_text().split("@media (max-width: 760px)", 1)[1]
        self.assertRegex(mobile, r"\.site-header\s*\{[^}]*padding:\s*16px 14px")
        self.assertRegex(mobile, r"\.layout\s*\{[^}]*padding:\s*14px")


class EditTokenGuardTests(unittest.TestCase):
    def setUp(self):
        self.guard = webui.EditTokenGuard(
            max_failures=3,
            failure_window=10,
            lock_seconds=30,
        )

    def test_blank_configuration_disables_token_check(self):
        self.assertEqual(
            self.guard.authenticate("client", "", "", now=0),
            (True, 0),
        )

    def test_correct_token_is_accepted(self):
        self.assertEqual(
            self.guard.authenticate("client", "correct", "correct", now=0),
            (True, 0),
        )

    def test_repeated_failures_lock_client(self):
        self.assertEqual(
            self.guard.authenticate("client", "wrong", "correct", now=0),
            (False, 0),
        )
        self.assertEqual(
            self.guard.authenticate("client", "wrong", "correct", now=1),
            (False, 0),
        )
        self.assertEqual(
            self.guard.authenticate("client", "wrong", "correct", now=2),
            (False, 30),
        )
        self.assertEqual(
            self.guard.authenticate("client", "correct", "correct", now=3),
            (False, 29),
        )
        self.assertEqual(
            self.guard.authenticate("client", "correct", "correct", now=32),
            (True, 0),
        )

    def test_failures_outside_window_do_not_accumulate(self):
        self.guard.authenticate("client", "wrong", "correct", now=0)
        self.guard.authenticate("client", "wrong", "correct", now=11)
        self.assertEqual(
            self.guard.authenticate("client", "wrong", "correct", now=12),
            (False, 0),
        )


if __name__ == "__main__":
    unittest.main()
