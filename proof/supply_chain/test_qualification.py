import json
import subprocess
import unittest
from qualification import (inventory,check_imports,check_pins,check_secret_markers,
                           evidence,synthetic_sign,verify_evidence,source_archive)

class Qualification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files=inventory()
        cls.runtime={"platform":"test","tools":{}}
        cls.commit="a"*40
        cls.head="b"*40
        cls.archive,cls.bom,cls.manifest=evidence(cls.files,cls.runtime,cls.commit,cls.head)
        cls.public,cls.signature=synthetic_sign(cls.manifest)

    def test_source_inventory_and_pins(self):
        check_imports(self.files)
        check_pins(self.files)
        check_secret_markers(self.files)

    def test_archive_and_sbom_reproducible(self):
        self.assertEqual((self.archive,self.bom,self.manifest),
            evidence(dict(reversed(list(self.files.items()))),self.runtime,self.commit,self.head))
        self.assertNotEqual(self.archive,source_archive({**self.files,"proof/extra.py":b"x=1\n"}))
        self.assertEqual(json.loads(self.bom)["bomFormat"],"CycloneDX")

    def test_undeclared_imports_denied(self):
        for name,raw in (("proof/test.py",b"import unexpected_external_package\n"),
                         ("proof/test.mjs",b"import x from 'external-package';\n"),
                         ("proof/test.mjs",b"const x=import('external-package');\n")):
            with self.assertRaises(ValueError):
                check_imports({**self.files,name:raw})

    def test_unpinned_action_denied(self):
        name=".github/workflows/foundation-docs.yml"
        with self.assertRaises(ValueError):
            check_pins({**self.files,name:self.files[name]+b"\n        uses: actions/checkout@main\n"})

    def test_secret_marker_denied(self):
        with self.assertRaises(ValueError):
            check_secret_markers({"proof/example.txt":b"-----BEGIN "+b"PRIVATE KEY-----"})

    def test_signature_binding_and_tampered_artifacts(self):
        verify_evidence(self.public,self.manifest,self.signature,self.archive,self.bom,self.runtime,self.commit,self.head)
        for archive,bom,head in ((self.archive+b"x",self.bom,self.head),(self.archive,self.bom+b"x",self.head),
                                  (self.archive,self.bom,"c"*40)):
            with self.assertRaises(ValueError):
                verify_evidence(self.public,self.manifest,self.signature,archive,bom,self.runtime,self.commit,head)
        with self.assertRaises(subprocess.CalledProcessError):
            verify_evidence(self.public,self.manifest+b"x",self.signature,self.archive,self.bom,self.runtime,self.commit,self.head)

if __name__=="__main__":
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Qualification))
    if not result.wasSuccessful() or result.skipped or result.testsRun!=6:
        raise SystemExit(1)
