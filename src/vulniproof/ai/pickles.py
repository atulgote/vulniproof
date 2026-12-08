"""A3, model files: which Python callables would a pickle import when loaded? Read by a restricted unpickler
in which every global becomes an inert stub (the "restricting globals" pattern of the pickle documentation,
taken all the way): nothing the file names is imported, called or run. Handles plain pickles, several pickles
in a row (old torch files), zip-based torch files (*.pkl members), joblib files with their arrays stored inside
the stream, compressed with gzip, zlib, bz2 or xz."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import pickle
import re
import struct
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import IO, Any, ClassVar

MAX_BYTES = 512 * 1024 * 1024  # larger pickle streams are reported as not checked
MAX_MEMBERS = 16
MAX_OPS = 5_000_000  # per file; real model pickles use thousands, a crafted file must not keep a scan busy
MAX_GLOBALS = 10_000  # distinct globals per file; real model pickles name tens
MAX_NESTING = 8  # object arrays inside joblib arrays inside ...

# Callables that run commands, open files or sockets, or load more code. A pickle importing any of these
# is treated as malicious (owner decision 2026-12-08: breaks the policy by default).
_ALL = "*"
DANGEROUS: dict[str, set[str] | str] = {
    "os": _ALL, "posix": _ALL, "nt": _ALL, "subprocess": _ALL, "sys": _ALL, "socket": _ALL, "shutil": _ALL,
    "runpy": _ALL, "importlib": _ALL, "pty": _ALL, "code": _ALL, "codeop": _ALL, "webbrowser": _ALL,
    "ctypes": _ALL, "multiprocessing": _ALL, "marshal": _ALL, "pickle": _ALL, "_pickle": _ALL, "cPickle": _ALL,
    "dill": _ALL, "cloudpickle": _ALL, "requests": _ALL, "urllib": _ALL, "http": _ALL, "ftplib": _ALL,
    "telnetlib": _ALL, "smtplib": _ALL, "asyncio": _ALL, "pip": _ALL, "setuptools": _ALL, "signal": _ALL,
    "platform": _ALL, "commands": _ALL, "popen2": _ALL, "pydoc": _ALL, "timeit": _ALL, "bdb": _ALL, "pdb": _ALL,
    "builtins": {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "delattr", "globals",
                 "locals", "vars", "input", "breakpoint", "exit", "quit", "execfile", "file", "apply"},
    "types": {"FunctionType", "CodeType", "LambdaType", "MethodType"},
    "operator": {"attrgetter", "methodcaller"},
    "_operator": {"attrgetter", "methodcaller"},
    "numpy.testing._private.utils": {"runstring"},
    "torch.hub": _ALL, "torch.serialization": {"load"}, "torch.storage": {"_load_from_bytes"},
}  # fmt: skip
# Modules whose classes and helpers appear in normal model files.
SAFE_PREFIXES = (
    "collections", "copyreg", "_codecs", "datetime", "decimal", "fractions", "uuid", "enum", "argparse", "pathlib",
    "re", "typing", "functools", "math", "numpy", "scipy", "sklearn", "pandas", "joblib", "torch", "torchvision",
    "torchaudio", "transformers", "tokenizers", "xgboost", "lightgbm", "catboost", "lightning", "pytorch_lightning",
    "timm", "omegaconf", "sentencepiece", "_collections_abc", "chromadb", "faiss", "sentence_transformers",
    "gensim", "spacy", "statsmodels", "networkx", "tiktoken",
)  # fmt: skip
SAFE_BUILTINS = {"set", "frozenset", "dict", "list", "tuple", "slice", "bytearray", "bytes", "complex", "int",
                 "float", "str", "bool", "range", "object", "NoneType", "Ellipsis", "NotImplemented"}  # fmt: skip


@dataclass
class Report:
    imports: set[tuple[str, str]] = field(default_factory=set)
    error: str | None = None  # the stream could not be read to the end
    skipped: str | None = None  # not checked at all (too large, unknown compression)

    def dangerous(self) -> list[str]:
        return sorted(f"{m}.{n}" for m, n in self.imports if verdict(m, n) == "dangerous")

    def unknown(self) -> list[str]:
        return sorted(f"{m}.{n}" for m, n in self.imports if verdict(m, n) == "unknown")


def verdict(module: str, name: str) -> str:
    module = {"__builtin__": "builtins", "__builtins__": "builtins"}.get(module, module)
    parts = module.split(".")
    for i in range(len(parts), 0, -1):
        rule = DANGEROUS.get(".".join(parts[:i]))
        if rule == _ALL or (isinstance(rule, set) and i == len(parts) and name in rule):
            return "dangerous"
    if module == "builtins":
        return "safe" if name in SAFE_BUILTINS else "unknown"
    if any(module == p or module.startswith(p + ".") for p in SAFE_PREFIXES):
        return "safe"
    return "unknown"


class _Limited(io.RawIOBase):
    """Reads at most MAX_BYTES from a (decompressing) stream: a compression bomb cannot exhaust memory."""

    def __init__(self, raw: IO[bytes]) -> None:
        self.raw, self.left, self.pos = raw, MAX_BYTES, 0

    def readable(self) -> bool:
        return True

    def tell(self) -> int:  # pickletools asks for the position; no seeking
        return self.pos

    def readinto(self, buf: bytearray | memoryview) -> int:  # type: ignore[override]
        if self.left <= 0:
            raise ValueError(f"more than {MAX_BYTES} bytes after decompression")
        data = self.raw.read(min(len(buf), self.left))
        n = len(data)
        buf[:n] = data
        self.left -= n
        self.pos += n
        return n


class _Zlib(io.RawIOBase):
    def __init__(self, raw: IO[bytes]) -> None:
        self.raw, self.d, self.buf, self.pos = raw, zlib.decompressobj(), b"", 0

    def readable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.pos

    def readinto(self, out: bytearray | memoryview) -> int:  # type: ignore[override]
        while not self.buf:
            if self.d.unconsumed_tail:  # input left over from the last call comes first
                self.buf = self.d.decompress(self.d.unconsumed_tail, 1 << 20)
                continue
            chunk = self.raw.read(65536)
            if not chunk:
                self.buf = self.d.flush()
                break
            self.buf = self.d.decompress(chunk, 1 << 20)
        n = min(len(out), len(self.buf))
        out[:n], self.buf = self.buf[:n], self.buf[n:]
        self.pos += n
        return n


_BIG = 1 << 20  # a data item larger than this is skipped in chunks, never held in memory
_MAX_FRAME = 64 << 20  # picklers write frames of about 64 KiB; a larger one is hostile
_MAX_LINE = 1 << 16  # protocol 0 text lines (GLOBAL, INT, STRING ...)
_DTYPE = re.compile(r"^[<>|=]?[a-zA-Z](\d+)")


class _Source:
    """The stream the unpickler reads. Every read is clamped to what is left of MAX_BYTES, so a length field
    in a hostile pickle can never make it allocate more than the stream holds."""

    def __init__(self, stream: IO[bytes]) -> None:
        self.stream, self.left = stream, MAX_BYTES

    def read(self, n: int = -1) -> bytes:
        n = self.left if n is None or n < 0 or n > self.left else n
        data = self.stream.read(n)
        self.left -= len(data)
        return data

    def readline(self) -> bytes:
        line = self.stream.readline(min(self.left, _MAX_LINE))
        self.left -= len(line)
        return line

    def skip(self, n: int) -> None:
        while n > 0:
            data = self.read(min(n, _BIG))
            if not data:
                raise EOFError("stream ends inside a data item")
            n -= len(data)

    def next_is_pickle(self) -> bool:
        peek = getattr(self.stream, "peek", None)
        return peek is not None and peek(1)[:1] == b"\x80"  # another pickle follows (protocol 2+)


class _Stub:
    """Stands in for every global a pickle names: calling, building or filling it records nothing and runs
    nothing. The pickle's own classes and functions are never imported."""

    __slots__ = ("args", "state")
    where: tuple[str, str] = ("?", "?")
    args: tuple[object, ...]
    state: object

    def __new__(cls, *args: object, **kwargs: object) -> _Stub:
        obj = object.__new__(cls)
        obj.args, obj.state = args, None
        return obj

    def __init__(self, *args: object, **kwargs: object) -> None:
        pass

    def __call__(self, *args: object, **kwargs: object) -> _Stub:
        return _Stub(*args)

    def append(self, item: object) -> None:
        pass

    def extend(self, items: object) -> None:
        pass

    def add(self, item: object) -> None:
        pass

    def __setitem__(self, key: object, value: object) -> None:
        pass


def _is_stub(obj: object) -> bool:
    return isinstance(obj, _Stub) or (isinstance(obj, type) and issubclass(obj, _Stub))


def _new(cls: object, args: tuple[object, ...]) -> _Stub:
    """An instance that keeps the global it was made from (needed to recognise joblib's array wrapper)."""
    return cls(*args) if isinstance(cls, type) and issubclass(cls, _Stub) else _Stub(*args)


_Base: Any = getattr(pickle, "_Unpickler")  # noqa: B009 - the pure-Python one: its opcodes can be replaced


class _Restricted(_Base):  # type: ignore[misc]
    """The pure-Python unpickler with every way to reach real code closed: globals, extension codes and
    persistent ids all become stubs, and only a stub may be called (REDUCE, NEWOBJ, OBJ, INST) or built
    (BUILD). Large data items are skipped, opcodes are counted. Joblib arrays stored inside the stream are
    stepped over the way joblib reads them, so what follows them is still read."""

    def __init__(self, source: _Source, report: Report, ops: list[int], classes: dict[tuple[str, str], type[_Stub]],
                 depth: int = 0) -> None:  # fmt: skip
        super().__init__(source, encoding="latin1")
        self.source, self.report, self.ops, self.classes, self.depth = source, report, ops, classes, depth

    def find_class(self, module: str, name: str) -> type[_Stub]:
        self.report.imports.add((str(module), str(name)))
        key = (str(module), str(name))
        if key not in self.classes:
            if len(self.classes) >= MAX_GLOBALS:
                raise pickle.UnpicklingError(f"more than {MAX_GLOBALS} different globals")
            self.classes[key] = type("Stub", (_Stub,), {"where": key, "__slots__": ()})
        return self.classes[key]

    def persistent_load(self, pid: object) -> _Stub:
        return _Stub(pid)

    dispatch: ClassVar[dict[int, Any]] = dict(_Base.dispatch)

    def _ext(self, code: int) -> None:
        import copyreg

        key = copyreg._inverted_registry.get(code)  # type: ignore[attr-defined]
        self.append(self.find_class(*key) if key else _Stub(code))

    def load_ext1(self) -> None:
        self._ext(self.read(1)[0])

    def load_ext2(self) -> None:
        self._ext(struct.unpack("<H", self.read(2))[0])

    def load_ext4(self) -> None:
        self._ext(struct.unpack("<i", self.read(4))[0])

    def load_reduce(self) -> None:
        args = self.stack.pop()
        if not _is_stub(self.stack[-1]) or not isinstance(args, tuple):
            raise pickle.UnpicklingError("REDUCE on something that is not an imported global")
        self.stack[-1] = self.stack[-1](*args)

    def load_newobj(self) -> None:
        args = self.stack.pop()
        if not _is_stub(self.stack[-1]) or not isinstance(args, tuple):
            raise pickle.UnpicklingError("NEWOBJ on something that is not an imported global")
        self.stack[-1] = _new(self.stack[-1], args)

    def load_newobj_ex(self) -> None:
        self.stack.pop()
        self.load_newobj()

    def load_obj(self) -> None:
        items = self.pop_mark()
        if not items or not _is_stub(items[0]):
            raise pickle.UnpicklingError("OBJ on something that is not an imported global")
        self.append(_new(items[0], tuple(items[1:])))

    def load_inst(self) -> None:
        module = self.readline()[:-1].decode("ascii")
        name = self.readline()[:-1].decode("ascii")
        cls = self.find_class(module, name)
        self.append(_new(cls, tuple(self.pop_mark())))

    def load_build(self) -> None:
        state = self.stack.pop()
        inst = self.stack[-1]
        if isinstance(inst, _Stub):
            inst.state = state
            module, name = type(inst).where
            if name == "NumpyArrayWrapper" and module.endswith("numpy_pickle"):
                self._skip_joblib_array(inst)

    def _skip_joblib_array(self, wrapper: _Stub) -> None:
        state = wrapper.state if isinstance(wrapper.state, dict) else {}
        shape, dtype = state.get("shape"), state.get("dtype")
        if not isinstance(shape, tuple) or not all(isinstance(d, int) and d >= 0 for d in shape):
            raise pickle.UnpicklingError("joblib array without a valid shape")
        if not isinstance(dtype, _Stub):
            raise pickle.UnpicklingError("joblib array without a dtype")
        code = dtype.args[0] if dtype.args and isinstance(dtype.args[0], str) else ""
        dstate = dtype.state if isinstance(dtype.state, tuple) else ()
        flags = dstate[7] if len(dstate) > 7 and isinstance(dstate[7], int) else 0
        if code.lstrip("<>|=").startswith("O") or flags & 1:  # object array: a nested pickle follows
            if self.depth >= MAX_NESTING:
                raise pickle.UnpicklingError("object arrays nested too deep")
            _Restricted(self.source, self.report, self.ops, self.classes, self.depth + 1).load()
            return
        size = dstate[5] if len(dstate) > 5 and isinstance(dstate[5], int) and dstate[5] > 0 else 0
        if not size and (m := _DTYPE.match(code)):
            size = int(m.group(1))
        if not size:
            raise pickle.UnpicklingError(f"joblib array with an unknown dtype {code[:20]!r}")
        if state.get("numpy_array_alignment_bytes") is not None:
            self.source.skip(self.source.read(1)[0] if self.source.left else 0)
        count = 1
        for d in shape:
            count *= d
        if count * size > self.source.left:
            raise pickle.UnpicklingError("joblib array larger than the file")
        self.source.skip(count * size)

    def _data(self, length: int, kind: type) -> None:
        if length > _BIG:
            self.read_skip(length)
            self.append(kind())
        else:
            raw = self.read(length)
            self.append(raw if kind is bytes else bytearray(raw) if kind is bytearray else raw.decode("latin1"))

    def read_skip(self, n: int) -> None:
        while n > 0:
            data = self.read(min(n, _BIG))
            if not data:
                raise EOFError("pickle ends inside a data item")
            n -= len(data)

    def load_binbytes(self) -> None:
        self._data(struct.unpack("<I", self.read(4))[0], bytes)

    def load_binbytes8(self) -> None:
        self._data(struct.unpack("<Q", self.read(8))[0], bytes)

    def load_bytearray8(self) -> None:
        self._data(struct.unpack("<Q", self.read(8))[0], bytearray)

    def load_binunicode(self) -> None:
        n = struct.unpack("<I", self.read(4))[0]
        if n > _BIG:
            self._data(n, str)
        else:
            self.append(str(self.read(n), "utf-8", "surrogatepass"))

    def load_binunicode8(self) -> None:
        n = struct.unpack("<Q", self.read(8))[0]
        if n > _BIG:
            self._data(n, str)
        else:
            self.append(str(self.read(n), "utf-8", "surrogatepass"))

    def load_binstring(self) -> None:
        n = struct.unpack("<i", self.read(4))[0]
        if n < 0:
            raise pickle.UnpicklingError("BINSTRING with a negative length")
        self._data(n, str)

    def load_long4(self) -> None:
        n = struct.unpack("<i", self.read(4))[0]
        if n < 0 or n > _BIG:
            raise pickle.UnpicklingError("LONG4 too long")
        self.append(int.from_bytes(self.read(n), "little", signed=True))

    def load_frame(self) -> None:
        size = struct.unpack("<Q", self.read(8))[0]
        if size > _MAX_FRAME:
            raise pickle.UnpicklingError(f"frame of {size} bytes")
        self._unframer.load_frame(size)


def _install_overrides() -> None:
    ops = {
        pickle.EXT1: _Restricted.load_ext1, pickle.EXT2: _Restricted.load_ext2, pickle.EXT4: _Restricted.load_ext4,
        pickle.REDUCE: _Restricted.load_reduce, pickle.NEWOBJ: _Restricted.load_newobj,
        pickle.NEWOBJ_EX: _Restricted.load_newobj_ex, pickle.OBJ: _Restricted.load_obj,
        pickle.INST: _Restricted.load_inst, pickle.BUILD: _Restricted.load_build,
        pickle.BINBYTES: _Restricted.load_binbytes, pickle.BINBYTES8: _Restricted.load_binbytes8,
        pickle.BYTEARRAY8: _Restricted.load_bytearray8, pickle.BINUNICODE: _Restricted.load_binunicode,
        pickle.BINUNICODE8: _Restricted.load_binunicode8, pickle.BINSTRING: _Restricted.load_binstring,
        pickle.LONG4: _Restricted.load_long4, pickle.FRAME: _Restricted.load_frame,
    }  # fmt: skip
    table = {**_Restricted.dispatch, **{op[0]: fn for op, fn in ops.items()}}

    def counted(fn: Callable[[_Restricted], None]) -> Callable[[_Restricted], None]:
        def run(self: _Restricted) -> None:
            self.ops[0] += 1
            if self.ops[0] > MAX_OPS:
                raise ValueError(f"more than {MAX_OPS} opcodes in one file")
            fn(self)

        return run

    _Restricted.dispatch = {code: counted(fn) for code, fn in table.items()}


_install_overrides()


def _imports(stream: IO[bytes], report: Report, max_pickles: int = 5) -> None:
    source, ops = _Source(stream), [0]
    classes: dict[tuple[str, str], type[_Stub]] = {}
    for _ in range(max_pickles):
        _Restricted(source, report, ops, classes).load()
        if not source.next_is_pickle():
            return


def inspect(path: str) -> Report:
    report = Report()
    try:
        with open(path, "rb") as fh:
            head = fh.read(6)
            fh.seek(0)
            if head.startswith(b"PK\x03\x04"):
                with zipfile.ZipFile(fh) as zf:
                    members = [m for m in zf.infolist() if m.filename.endswith(".pkl")][:MAX_MEMBERS]
                    if not members:
                        report.skipped = "zip file without a pickle inside"
                    for m in members:
                        if m.file_size > MAX_BYTES:
                            report.skipped = f"{m.filename}: larger than {MAX_BYTES} bytes"
                            continue
                        with zf.open(m) as member:
                            _imports(io.BufferedReader(_Limited(member)), report)
            elif head.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"\x5d\x00\x00")):
                inner: gzip.GzipFile | bz2.BZ2File | lzma.LZMAFile
                if head.startswith(b"\x1f\x8b"):
                    inner = gzip.GzipFile(fileobj=fh)
                elif head.startswith(b"BZh"):
                    inner = bz2.BZ2File(fh)
                elif head.startswith(b"\x5d"):  # legacy .lzma ("alone"), what joblib's compress="lzma" writes
                    inner = lzma.LZMAFile(fh, format=lzma.FORMAT_ALONE)  # noqa: SIM115 - closed by the with below
                else:
                    inner = lzma.LZMAFile(fh)  # noqa: SIM115 - closed by the with below
                with inner:
                    _imports(io.BufferedReader(_Limited(inner)), report)  # type: ignore[arg-type]
            elif head[:1] == b"x" and head[1:2] in (b"\x01", b"\x5e", b"\x9c", b"\xda"):
                _imports(io.BufferedReader(_Limited(_Zlib(fh))), report)  # type: ignore[arg-type]
            elif head.startswith(b"\x04\x22\x4d\x18"):
                report.skipped = "compressed with lz4 (not checked)"
            else:
                fh.seek(0, io.SEEK_END)
                if fh.tell() > MAX_BYTES:
                    report.skipped = f"larger than {MAX_BYTES} bytes"
                    return report
                fh.seek(0)
                _imports(fh, report)
    except Exception as exc:  # hostile input: any failure means 'not checked', never a crash
        report.error = f"{type(exc).__name__}: {str(exc)[:120]}"
    return report


def is_pickle_like(path: str) -> bool:
    """For .bin files, which are often not pickles: only zip-with-pickle or a protocol 2+ pickle header."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
            if head.startswith(b"PK\x03\x04"):
                fh.seek(0)
                with zipfile.ZipFile(fh) as zf:
                    return any(n.endswith(".pkl") for n in zf.namelist())
            return head[:1] == b"\x80" and head[1:2] in (b"\x02", b"\x03", b"\x04", b"\x05")
    except (OSError, zipfile.BadZipFile):
        return False
