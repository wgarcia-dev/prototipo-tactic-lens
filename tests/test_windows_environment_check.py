import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from scripts.quality.environment_check import active_pins, differences, sigma_is_editable_from


class WindowsEnvironmentCheckTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.lock = self.root / "requirements.lock.txt"

    def test_lock_checks_only_the_current_python_marker(self):
        minor = f"{sys.version_info.major}.{sys.version_info.minor}"
        self.lock.write_text(
            f'numpy==2.3.5; python_version == "{minor}"\n'
            f'numpy==2.2.6; python_version != "{minor}"\n',
            encoding="utf-8",
        )
        self.assertEqual(list(active_pins(self.lock)), [("numpy", "2.3.5")])
        with patch("scripts.quality.environment_check.version", return_value="2.2.6"):
            self.assertEqual(
                differences(self.lock),
                [{"paquete": "numpy", "requerida": "2.3.5", "instalada": "2.2.6"}],
            )

    def test_lock_rejects_a_non_exact_version(self):
        self.lock.write_text("numpy>=2.3\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            list(active_pins(self.lock))

    def test_sigma_must_be_editable_from_the_current_clone(self):
        installed = Mock()
        with patch("scripts.quality.environment_check.distribution", return_value=installed):
            for folder, editable, expected in (
                (self.root / "tacticlens-sigma-lab", True, True),
                (self.root / "otro-clon", True, False),
                (self.root / "tacticlens-sigma-lab", False, False),
            ):
                with self.subTest(folder=folder, editable=editable):
                    installed.read_text.return_value = json.dumps(
                        {"url": folder.resolve().as_uri(), "dir_info": {"editable": editable}}
                    )
                    self.assertEqual(sigma_is_editable_from(self.root), expected)
