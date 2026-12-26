import io
import json
import os
import shutil
import tarfile
from pathlib import Path, PurePosixPath

from .encrypter import Encrypter, resolve_passphrase

# Trailer frame: <payload><TRAILER_TAG><20-digit length>. Written after the
# payload; read back by searching from the end so trailing bytes (e.g. a
# newline a mail system appends) don't break extraction.
TRAILER_TAG = b'__ABS_TRAILER__'
TRAILER_LEN_DIGITS = 20


def strip_notebook(text: str) -> str:
    """Drop cell outputs and execution counts from a .ipynb before packing.

    Notebook outputs (streamed text, images, tables) are usually the bulk of a
    notebook and aren't needed to reproduce the code. Anything that isn't a
    parseable notebook is returned unchanged.
    """
    try:
        notebook = json.loads(text)
    except json.JSONDecodeError:
        return text

    if not isinstance(notebook, dict):
        return text
    cells = notebook.get('cells')
    if not isinstance(cells, list):
        return text

    changed = False
    for cell in cells:
        if not isinstance(cell, dict) or cell.get('cell_type') != 'code':
            continue
        if cell.get('outputs'):
            cell['outputs'] = []
            changed = True
        if cell.get('execution_count') is not None:
            cell['execution_count'] = None
            changed = True

    if not changed:
        return text

    return json.dumps(notebook, ensure_ascii=False, separators=(',', ':'))


class FileHandler:
    def __init__(self, carrier_file, directory_to_encrypt='', extensions='.py', passphrase=None):
        self.source_file = carrier_file
        self.copy_of_file = ''
        self.dir_to_encrypt = directory_to_encrypt
        self.encrypter = Encrypter(passphrase if passphrase is not None else resolve_passphrase())
        self.file_extensions = [ext.strip().lower() for ext in extensions.split(',') if ext.strip()]

    # --- carrier handling ---------------------------------------------------
    def create_carrier_copy(self):
        source = Path(self.source_file).resolve()
        if source.parent.name == 'loaded':
            raise ValueError(
                f"carrier {source} is already inside a 'loaded' directory; "
                "use an original PDF as the carrier"
            )
        new_dir = source.parent / 'loaded'
        new_dir.mkdir(exist_ok=True)
        self.copy_of_file = new_dir / source.name
        if self.copy_of_file == source:
            raise ValueError('carrier copy would overwrite the source file')
        shutil.copyfile(source, self.copy_of_file)

    def add_payload(self, payload: bytes):
        if not self.copy_of_file:
            raise RuntimeError('create_carrier_copy() must be called before add_payload()')
        length_field = f'{len(payload):0{TRAILER_LEN_DIGITS}d}'.encode('ascii')
        with open(self.copy_of_file, 'ab') as f:
            f.write(payload)
            f.write(TRAILER_TAG)
            f.write(length_field)

    def read_payload(self) -> bytes:
        with open(self.source_file, 'rb') as f:
            content = f.read()

        tag_pos = content.rfind(TRAILER_TAG)
        if tag_pos == -1:
            raise ValueError('no payload found: missing trailer')

        len_start = tag_pos + len(TRAILER_TAG)
        length_field = content[len_start:len_start + TRAILER_LEN_DIGITS]
        if len(length_field) != TRAILER_LEN_DIGITS or not length_field.isdigit():
            raise ValueError('no payload found: malformed trailer')

        payload_len = int(length_field)
        payload_end = tag_pos
        payload_start = payload_end - payload_len
        if payload_start < 0:
            raise ValueError(
                f'no payload found: length trailer ({payload_len}) is inconsistent with file size'
            )

        return content[payload_start:payload_end]

    # --- payload build / reconstruct ---------------------------------------
    def build_payload(self) -> bytes:
        if not os.path.isdir(self.dir_to_encrypt):
            raise ValueError(f'not a directory: {self.dir_to_encrypt}')

        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w') as tar:
            for root, dirs, files in os.walk(self.dir_to_encrypt):
                dirs.sort()
                for file in sorted(files):
                    ext = os.path.splitext(file)[-1].lower()
                    if ext not in self.file_extensions or '-checkpoint.ipynb' in file:
                        continue

                    file_full_name = os.path.join(root, file)
                    rel_path = Path(os.path.relpath(file_full_name, self.dir_to_encrypt)).as_posix()

                    with open(file_full_name, 'rb') as f:
                        data = f.read()

                    if ext == '.ipynb':
                        try:
                            text = data.decode('utf-8')
                        except UnicodeDecodeError as exc:
                            raise ValueError(f'{file_full_name} is not valid UTF-8') from exc
                        data = strip_notebook(text).encode('utf-8')

                    # deterministic entry: fixed mtime/mode so the payload is stable
                    info = tarfile.TarInfo(name=rel_path)
                    info.size = len(data)
                    info.mtime = 0
                    info.mode = 0o644
                    tar.addfile(info, io.BytesIO(data))

        return buffer.getvalue()

    @staticmethod
    def reconstruct_payload(payload: bytes, root_name: str, base_dir='assets'):
        out_root = Path(base_dir).joinpath(root_name).resolve()

        try:
            with tarfile.open(fileobj=io.BytesIO(payload), mode='r') as tar:
                members = tar.getmembers()
                if not members:
                    raise ValueError('payload contains no files')

                for member in members:
                    if not member.isfile():
                        raise ValueError(f'refusing non-regular tar entry: {member.name}')

                    rel_path = PurePosixPath(member.name)
                    if rel_path.is_absolute() or '..' in rel_path.parts:
                        raise ValueError(f'refusing unsafe path in payload: {member.name}')

                    target = out_root.joinpath(*rel_path.parts)
                    if not target.resolve().is_relative_to(out_root):
                        raise ValueError(f'refusing unsafe path in payload: {member.name}')

                    target.parent.mkdir(parents=True, exist_ok=True)
                    source = tar.extractfile(member)
                    with open(target, 'wb') as f:
                        f.write(source.read())
        except tarfile.TarError as exc:
            raise ValueError(f'payload is not a valid tar archive: {exc}') from exc
