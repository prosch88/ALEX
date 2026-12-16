#!/usr/bin/env python3
# WhatsApp .crypt15 offline decryptor for ALEX.
# Accepts the 64-digit end-to-end backup key the examiner reads off the phone
# (Settings -> Chats -> Chat backup -> End-to-end encrypted backup).
# Works on a single .crypt15 file or in bulk over a folder / ZIP.
#
# Same algorithm as Traverso Acquisition Suite (core/whatsapp_crypt15.py),
# validated against its fixture tests/fixtures/whatsapp_crypt/fixture15.crypt15.
# AES-256-GCM with an HMAC-SHA256 key derivation; the GCM tag is what proves
# the key and the file are right.

from __future__ import annotations

import hashlib
import hmac
import re
import tempfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator, List, Optional

from Crypto.Cipher import AES


SQLITE_MAGIC = b"SQLite format 3\x00"
INFO_DERIVACION = b"backup encryption"
GCM_TAG_LEN = 16
HEX_KEY_CHARS = 64
CRYPT_SUFFIXES = (".crypt15",)


class WaDecryptError(Exception):
    """Any decryption / parsing failure the UI should surface."""


# ---------------------------------------------------------------------------
# Key handling

def normalize_hex_key(raw: str) -> bytes:
    """The 64-digit key as typed, with spaces, dashes or new lines ignored.
    Returns 32 raw bytes or raises WaDecryptError with the reason."""
    limpia = re.sub(r"[\s\-]", "", raw or "").lower()
    if not re.fullmatch(r"[0-9a-f]*", limpia):
        extranos = sorted(set(re.sub(r"[0-9a-f]", "", limpia)))
        raise WaDecryptError(
            f"The key accepts only 0-9 and a-f. Invalid characters: {' '.join(extranos)}"
        )
    if len(limpia) != HEX_KEY_CHARS:
        raise WaDecryptError(
            f"The key must contain {HEX_KEY_CHARS} hex digits. "
            "You entered {len(limpia)}."
        )
    return bytes.fromhex(limpia)


def derive_cipher_key(root_key: bytes) -> bytes:
    pseudoaleatoria = hmac.new(b"\x00" * 32, root_key, hashlib.sha256).digest()
    return hmac.new(pseudoaleatoria, INFO_DERIVACION + b"\x01", hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# Header: the format is not documented by WhatsApp and has changed between
# versions, so every 16-byte field of the protobuf header is a candidate IV
# and only the GCM tag decides which one is right.

def _varint(dato: bytes, posicion: int):
    valor, corrimiento = 0, 0
    while True:
        if posicion >= len(dato) or corrimiento > 63:
            raise ValueError("Truncated varint")
        byte = dato[posicion]
        posicion += 1
        valor |= (byte & 0x7F) << corrimiento
        if not byte & 0x80:
            return valor, posicion
        corrimiento += 7


def _campos_de_bytes(dato: bytes, profundidad: int = 0) -> Iterator[bytes]:
    posicion = 0
    while posicion < len(dato):
        etiqueta, posicion = _varint(dato, posicion)
        tipo = etiqueta & 7
        if tipo == 0:
            _, posicion = _varint(dato, posicion)
        elif tipo == 1:
            posicion += 8
        elif tipo == 5:
            posicion += 4
        elif tipo == 2:
            tamano, posicion = _varint(dato, posicion)
            if posicion + tamano > len(dato):
                raise ValueError("Field extends beyond the end of the data")
            campo = dato[posicion:posicion + tamano]
            posicion += tamano
            yield campo
            if profundidad < 4:
                try:
                    yield from list(_campos_de_bytes(campo, profundidad + 1))
                except ValueError:
                    pass
        else:
            raise ValueError("Unknown field type")


def _separar(bruto: bytes):
    """Split a .crypt15 file into its protobuf header and payload."""
    if len(bruto) < 64:
        raise WaDecryptError("The file is too short to be a .crypt15 backup.")
    tamano = bruto[0]
    inicio = 2 if bruto[1] == 0x01 else 1
    encabezado = bruto[inicio:inicio + tamano]
    if len(encabezado) != tamano or tamano < 16:
        raise WaDecryptError("Invalid .crypt15 header format.")
    return encabezado, bruto[inicio + tamano:]


def _vectores_candidatos(encabezado: bytes) -> List[bytes]:
    try:
        campos = list(_campos_de_bytes(encabezado))
    except ValueError as exc:
        raise WaDecryptError(f"Could not parse the header: {exc}") from exc
    vistos, candidatos = set(), []
    for campo in campos:
        if len(campo) == 16 and campo not in vistos:
            vistos.add(campo)
            candidatos.append(campo)
    if not candidatos:
        raise WaDecryptError("The header contains no 16-byte initialization vector.")
    return candidatos


# ---------------------------------------------------------------------------
# Core decryption

@dataclass
class DecryptResult:
    source: Path
    output: Path
    bytes_in: int
    bytes_out: int
    sha256_in: str
    sha256_out: str
    notes: list[str] = field(default_factory=list)

    def as_text(self) -> str:
        lineas = [
            f"Input  : {self.source.name}",
            f"Output : {self.output.name}",
            f"Size   : {self.bytes_in:,} B  ->  {self.bytes_out:,} B",
            f"SHA-256 input  : {self.sha256_in}",
            f"SHA-256 output : {self.sha256_out}",
        ]
        for n in self.notes:
            lineas.append(f"Note: {n}")
        return "\n".join(lineas)


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for bloque in iter(lambda: fh.read(chunk), b""):
            h.update(bloque)
    return h.hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decrypt_crypt15(src: Path, root_key: bytes, dst: Path,
                    exigir_sqlite: bool = True) -> DecryptResult:
    """Decrypt one .crypt15 into dst. dst is written only if GCM authenticates.
    exigir_sqlite=False is for media (images, audio, video, stickers)."""
    src = Path(src)
    dst = Path(dst)
    if not src.name.lower().endswith(CRYPT_SUFFIXES):
        raise WaDecryptError(f"{src.name} is not a .crypt15 file.")
    data = src.read_bytes()

    encabezado, restante = _separar(data)
    cifra_clave = derive_cipher_key(root_key)

    # Two layouts seen in the wild: with and without a 16-byte MD5 after the tag.
    disposiciones = []
    if len(restante) > 2 * GCM_TAG_LEN:
        disposiciones.append(restante[:-GCM_TAG_LEN])
    disposiciones.append(restante)

    claro = None
    for vector in _vectores_candidatos(encabezado):
        for cifrado_con_tag in disposiciones:
            if len(cifrado_con_tag) < GCM_TAG_LEN:
                continue
            ciphertext, tag = cifrado_con_tag[:-GCM_TAG_LEN], cifrado_con_tag[-GCM_TAG_LEN:]
            cipher = AES.new(cifra_clave, AES.MODE_GCM, nonce=vector)
            try:
                claro = cipher.decrypt_and_verify(ciphertext, tag)
                break
            except ValueError:
                continue
        if claro is not None:
            break
    if claro is None:
        raise WaDecryptError(
            f"{src.name}: Authentication failed. The key is incorrect "
            "or the file was modified. No output was written."
        )

    notas: list[str] = []
    try:
        banco = zlib.decompress(claro)
    except zlib.error:
        banco = claro
        notas.append("The data was saved without zlib decompression.")
    if exigir_sqlite and not banco.startswith(SQLITE_MAGIC):
        raise WaDecryptError(f"{src.name}: The decrypted data is not a SQLite database.")

    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        dst.write_bytes(banco)
    except OSError:
        if dst.exists():
            try:
                dst.unlink()
            except OSError:
                pass
        raise

    return DecryptResult(
        source=src,
        output=dst,
        bytes_in=len(data),
        bytes_out=len(banco),
        sha256_in=_sha256_bytes(data),
        sha256_out=_sha256_bytes(banco),
        notes=notas,
    )


# ---------------------------------------------------------------------------
# Batch over a folder / ZIP

def _clean_output_name(src_name: str) -> str:
    """msgstore.db.crypt15 -> msgstore.db"""
    for suf in CRYPT_SUFFIXES:
        if src_name.lower().endswith(suf):
            return src_name[: -len(suf)]
    return src_name + ".dec"


def discover_crypts_in_folder(folder: Path) -> list[Path]:
    folder = Path(folder)
    if not folder.is_dir():
        return []
    encontrados = [p for p in folder.rglob("*")
                   if p.is_file() and p.name.lower().endswith(CRYPT_SUFFIXES)]
    encontrados.sort()
    return encontrados


def _error_result(src: Path, dst: Path, size: int, sha_in: str, exc: Exception) -> DecryptResult:
    return DecryptResult(
        source=src, output=dst, bytes_in=size, bytes_out=0,
        sha256_in=sha_in, sha256_out="", notes=[f"ERROR: {exc}"],
    )


def decrypt_folder(folder: Path, root_key: bytes, outdir: Path,
                   progress_cb: Optional[Callable[[int, int, str], None]] = None
                   ) -> list[DecryptResult]:
    folder = Path(folder)
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    targets = discover_crypts_in_folder(folder)
    if not targets:
        raise WaDecryptError(f"No .crypt15 files found in {folder}.")
    results: list[DecryptResult] = []
    total = len(targets)
    for i, src in enumerate(targets, start=1):
        if progress_cb:
            progress_cb(i, total, src.name)
        rel = src.relative_to(folder)
        dst = outdir / rel.parent / _clean_output_name(rel.name)
        try:
            results.append(decrypt_crypt15(src, root_key, dst, exigir_sqlite=False))
        except WaDecryptError as exc:
            results.append(_error_result(src, dst, src.stat().st_size, sha256_file(src), exc))
    return results


def decrypt_zip(zip_path: Path, root_key: bytes, outdir: Path,
                progress_cb: Optional[Callable[[int, int, str], None]] = None
                ) -> list[DecryptResult]:
    zip_path = Path(zip_path)
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    results: list[DecryptResult] = []
    with zipfile.ZipFile(zip_path, "r") as zf, tempfile.TemporaryDirectory(dir=outdir) as workdir:
        entradas = [info for info in zf.infolist()
                    if not info.is_dir() and info.filename.lower().endswith(CRYPT_SUFFIXES)]
        if not entradas:
            raise WaDecryptError(f"No .crypt15 files found in {zip_path.name}.")
        total = len(entradas)
        for i, info in enumerate(entradas, start=1):
            if progress_cb:
                progress_cb(i, total, info.filename)
            rel = Path(info.filename)
            dst = outdir / rel.parent / _clean_output_name(rel.name)
            if rel.anchor or ".." in rel.parts or outdir.resolve() not in dst.resolve().parents:
                raise WaDecryptError(f"Unsafe ZIP entry: {info.filename}")
            tmp = Path(workdir) / rel.name
            with zf.open(info, "r") as zfh, tmp.open("wb") as out:
                while True:
                    bloque = zfh.read(1 << 20)
                    if not bloque:
                        break
                    out.write(bloque)
            try:
                result = decrypt_crypt15(tmp, root_key, dst, exigir_sqlite=False)
                result.source = rel
                results.append(result)
            except WaDecryptError as exc:
                results.append(_error_result(Path(info.filename), dst, tmp.stat().st_size,
                                             sha256_file(tmp), exc))
            finally:
                try:
                    tmp.unlink()
                except OSError:
                    pass
    return results


# ---------------------------------------------------------------------------
# Report

def write_report(results: Iterable[DecryptResult], out_path: Path) -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    ok = err = 0
    with out_path.open("w", encoding="utf-8") as fh:
        fh.write("ALEX - WhatsApp .crypt15 decryption\n")
        fh.write("=" * 60 + "\n\n")
        for r in results:
            fh.write(r.as_text() + "\n")
            fh.write("-" * 60 + "\n")
            if r.bytes_out > 0:
                ok += 1
            else:
                err += 1
        fh.write(f"\nTotal: {ok} ok, {err} failed\n")
    return out_path
