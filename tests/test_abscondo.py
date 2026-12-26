import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path

from abscondo.cli import main as cli_main
from abscondo.compression import COMPRESSION_NONE, COMPRESSION_ZLIB
from abscondo.encrypter import Encrypter, AuthenticationError
from abscondo.filehandler import FileHandler

PASSPHRASE = 'test-passphrase'


def make_tree(root):
    (root / 'sub').mkdir(parents=True)
    (root / 'a.py').write_text('print("a")\n')
    (root / 'sub' / 'b.py').write_text('x = 1')          # no trailing newline
    (root / 'notes.txt').write_text('ignore me\n')
    (root / 'nb.ipynb').write_text('{"cells": []}\n')
    checkpoints = root / '.ipynb_checkpoints'
    checkpoints.mkdir()
    (checkpoints / 'nb-checkpoint.ipynb').write_text('{"cells": []}\n')


class CryptoTest(unittest.TestCase):
    def test_roundtrip(self):
        e = Encrypter(PASSPHRASE)
        msg = b'hello world' * 50
        c = e.encrypt(msg)
        self.assertEqual(c[:4], b'ABSC')
        self.assertEqual(e.decrypt(c), msg)

    def test_wrong_passphrase_rejected(self):
        c = Encrypter(PASSPHRASE).encrypt(b'secret')
        with self.assertRaises(AuthenticationError):
            Encrypter('nope').decrypt(c)

    def test_tamper_rejected(self):
        e = Encrypter(PASSPHRASE)
        c = bytearray(e.encrypt(b'secret'))
        c[-1] ^= 0x01
        with self.assertRaises(AuthenticationError):
            e.decrypt(bytes(c))

    def test_truncated_rejected(self):
        e = Encrypter(PASSPHRASE)
        c = e.encrypt(b'secret')
        with self.assertRaises(AuthenticationError):
            e.decrypt(c[:-3])

    def test_compressible_payload_is_compressed(self):
        e = Encrypter(PASSPHRASE)
        msg = b'A' * 10000
        c = e.encrypt(msg)
        self.assertEqual(c[5], COMPRESSION_ZLIB)     # method byte in the header
        self.assertLess(len(c), len(msg))            # smaller, header+tag included
        self.assertEqual(e.decrypt(c), msg)

    def test_incompressible_payload_stored_uncompressed(self):
        e = Encrypter(PASSPHRASE)
        msg = os.urandom(64)                         # random data won't shrink
        c = e.encrypt(msg)
        self.assertEqual(c[5], COMPRESSION_NONE)
        self.assertEqual(e.decrypt(c), msg)

    def test_unknown_version_rejected(self):
        e = Encrypter(PASSPHRASE)
        c = bytearray(e.encrypt(b'x'))
        c[4] = 1                                     # pretend it's v1
        with self.assertRaises(AuthenticationError):
            e.decrypt(bytes(c))


class PayloadTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.carrier = self.tmp / 'carrier.pdf'
        self.carrier.write_bytes(b'%PDF-1.4\nfake\n%%EOF\n')
        self._cwd = os.getcwd()
        os.chdir(self.tmp)  # reconstruct_payload writes under ./assets

    def tearDown(self):
        os.chdir(self._cwd)
        self._tmp.cleanup()

    def test_build_payload_filters(self):
        work = self.tmp / 'proj'
        make_tree(work)
        fh = FileHandler(str(self.carrier), str(work), '.py,.ipynb', passphrase=PASSPHRASE)
        payload = fh.build_payload()
        self.assertIn(b'a.py', payload)
        self.assertIn(b'sub/b.py', payload)
        self.assertIn(b'nb.ipynb', payload)
        self.assertNotIn(b'notes.txt', payload)
        self.assertNotIn(b'nb-checkpoint.ipynb', payload)

    def test_full_roundtrip(self):
        work = self.tmp / 'proj'
        make_tree(work)

        fh = FileHandler(str(self.carrier), str(work), '.py', passphrase=PASSPHRASE)
        fh.create_carrier_copy()
        fh.add_payload(fh.encrypter.encrypt(fh.build_payload()))

        reader = FileHandler(str(fh.copy_of_file), passphrase=PASSPHRASE)
        payload = reader.encrypter.decrypt(reader.read_payload())
        reader.reconstruct_payload(payload, 'proj')

        self.assertEqual((self.tmp / 'assets' / 'proj' / 'a.py').read_text(), 'print("a")\n')
        self.assertEqual((self.tmp / 'assets' / 'proj' / 'sub' / 'b.py').read_text(), 'x = 1')
        self.assertFalse((self.tmp / 'assets' / 'proj' / 'notes.txt').exists())

    def test_notebook_outputs_stripped(self):
        work = self.tmp / 'proj'
        work.mkdir()
        notebook = {
            'cells': [
                {
                    'cell_type': 'code',
                    'execution_count': 3,
                    'metadata': {},
                    'outputs': [{'output_type': 'stream', 'name': 'stdout',
                                 'text': ['HUGE OUTPUT\n']}],
                    'source': ['print(1)'],
                },
                {'cell_type': 'markdown', 'metadata': {}, 'source': ['# title']},
            ],
            'metadata': {},
            'nbformat': 4,
            'nbformat_minor': 5,
        }
        (work / 'notebook.ipynb').write_text(json.dumps(notebook))

        fh = FileHandler(str(self.carrier), str(work), '.ipynb', passphrase=PASSPHRASE)
        payload = fh.build_payload()
        self.assertNotIn(b'HUGE OUTPUT', payload)

        fh.create_carrier_copy()
        fh.add_payload(fh.encrypter.encrypt(fh.build_payload()))
        reader = FileHandler(str(fh.copy_of_file), passphrase=PASSPHRASE)
        text = reader.encrypter.decrypt(reader.read_payload())
        reader.reconstruct_payload(text, 'proj')

        recovered = json.loads((self.tmp / 'assets' / 'proj' / 'notebook.ipynb').read_text())
        self.assertEqual(recovered['cells'][0]['outputs'], [])
        self.assertIsNone(recovered['cells'][0]['execution_count'])
        self.assertEqual(recovered['cells'][1]['source'], ['# title'])

    def test_path_with_spaces(self):
        work = self.tmp / 'my proj'
        (work / 'some dir').mkdir(parents=True)
        (work / 'some dir' / 'file name.py').write_text('y = 2\n')

        fh = FileHandler(str(self.carrier), str(work), '.py', passphrase=PASSPHRASE)
        fh.create_carrier_copy()
        fh.add_payload(fh.encrypter.encrypt(fh.build_payload()))

        reader = FileHandler(str(fh.copy_of_file), passphrase=PASSPHRASE)
        text = reader.encrypter.decrypt(reader.read_payload())
        reader.reconstruct_payload(text, 'my proj')

        out = self.tmp / 'assets' / 'my proj' / 'some dir' / 'file name.py'
        self.assertEqual(out.read_text(), 'y = 2\n')

    def test_binary_file_roundtrip(self):
        work = self.tmp / 'proj'
        work.mkdir()
        blob = bytes(range(256)) * 8
        (work / 'data.bin').write_bytes(blob)

        fh = FileHandler(str(self.carrier), str(work), '.bin', passphrase=PASSPHRASE)
        fh.create_carrier_copy()
        fh.add_payload(fh.encrypter.encrypt(fh.build_payload()))

        reader = FileHandler(str(fh.copy_of_file), passphrase=PASSPHRASE)
        reader.reconstruct_payload(reader.encrypter.decrypt(reader.read_payload()), 'proj')

        self.assertEqual((self.tmp / 'assets' / 'proj' / 'data.bin').read_bytes(), blob)

    def test_reconstruct_rejects_traversal(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w') as tar:
            data = b'evil'
            info = tarfile.TarInfo(name='../evil.txt')
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        with self.assertRaises(ValueError):
            FileHandler.reconstruct_payload(buffer.getvalue(), 'proj')

    def test_read_payload_tolerates_trailing_bytes(self):
        work = self.tmp / 'proj'
        work.mkdir()
        (work / 'a.py').write_text('print(1)\n')

        fh = FileHandler(str(self.carrier), str(work), '.py', passphrase=PASSPHRASE)
        fh.create_carrier_copy()
        fh.add_payload(fh.encrypter.encrypt(fh.build_payload()))

        # simulate a mail system appending junk after the attachment
        with open(fh.copy_of_file, 'ab') as f:
            f.write(b'\r\n-- appended by mail server --\r\n')

        reader = FileHandler(str(fh.copy_of_file), passphrase=PASSPHRASE)
        payload = reader.encrypter.decrypt(reader.read_payload())
        reader.reconstruct_payload(payload, 'proj')
        self.assertEqual((self.tmp / 'assets' / 'proj' / 'a.py').read_text(), 'print(1)\n')

    def test_read_payload_without_trailer(self):
        bogus = self.tmp / 'plain.pdf'
        bogus.write_bytes(b'%PDF-1.4\nno payload here\n%%EOF\n')
        fh = FileHandler(str(bogus), passphrase=PASSPHRASE)
        with self.assertRaises(ValueError):
            fh.read_payload()

    def test_carrier_in_loaded_dir_rejected(self):
        loaded = self.tmp / 'loaded'
        loaded.mkdir()
        p = loaded / 'x.pdf'
        p.write_bytes(b'%PDF-1.4\n%%EOF\n')
        fh = FileHandler(str(p), passphrase=PASSPHRASE)
        with self.assertRaises(ValueError):
            fh.create_carrier_copy()


class CliTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._cwd = os.getcwd()
        os.chdir(self.tmp)
        self._old_env = os.environ.get('ABSCONDO_PASSPHRASE')
        os.environ['ABSCONDO_PASSPHRASE'] = PASSPHRASE

        (self.tmp / 'src').mkdir()
        (self.tmp / 'src' / 'a.py').write_text('print(1)\n')
        (self.tmp / 'carrier.pdf').write_bytes(b'%PDF-1.4\n%%EOF\n')
        self.config = self.tmp / 'config.ini'
        self.config.write_text(
            '[DEFAULT]\n'
            f'CARRIER_FILE_PATH = {self.tmp / "carrier.pdf"}\n'
            f'DIRECTORY_TO_LOAD = {self.tmp / "src"}\n'
            'PROJECT_NAME = proj\n'
            'EXTENSIONS = .py\n'
        )

    def tearDown(self):
        if self._old_env is None:
            os.environ.pop('ABSCONDO_PASSPHRASE', None)
        else:
            os.environ['ABSCONDO_PASSPHRASE'] = self._old_env
        os.chdir(self._cwd)
        self._tmp.cleanup()

    def test_pack_then_unpack(self):
        self.assertEqual(cli_main(['pack', '--config', str(self.config)]), 0)
        self.assertTrue((self.tmp / 'loaded' / 'carrier.pdf').exists())
        self.assertEqual(cli_main(['unpack', '--config', str(self.config)]), 0)
        self.assertEqual((self.tmp / 'assets' / 'proj' / 'a.py').read_text(), 'print(1)\n')


if __name__ == '__main__':
    unittest.main()
