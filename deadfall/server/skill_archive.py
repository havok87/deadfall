"""Bounded ZIP extraction, including the two standardized Zstandard method IDs."""
import io
import struct
import zlib
from pathlib import PurePosixPath
import zstandard


def filename(info):
    name = info.orig_filename
    if not info.flag_bits & 0x800:
        raw = name.encode('cp437')
        for encoding in ('utf-8', 'gbk'):
            try:
                name = raw.decode(encoding)
                break
            except UnicodeError:
                pass
    if '\x00' in name or '\\' in name or PurePosixPath(name).is_absolute() or '..' in PurePosixPath(name).parts:
        raise ValueError('invalid archive path')
    return name


def read(archive, info):
    if info.flag_bits & 1:
        raise ValueError('encrypted skill archives are not supported')
    if info.compress_type not in (0,8,12,20,93):
        raise ValueError(f'unsupported ZIP compression method {info.compress_type}; use store, deflate, bzip2 or Zstandard')
    if info.compress_type not in (20,93):
        with archive.open(info) as source:
            data = source.read(info.file_size + 1)
    else:
        source = archive.fp
        source.seek(info.header_offset)
        header = source.read(30)
        if len(header)!=30 or header[:4]!=b'PK\x03\x04':
            raise ValueError('invalid ZIP local header')
        name_size, extra_size = struct.unpack_from('<HH',header,26)
        source.seek(name_size+extra_size,1)
        compressed = source.read(info.compress_size)
        try:
            with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(compressed)) as stream:
                data = stream.read(info.file_size + 1)
        except zstandard.ZstdError as exc:
            raise ValueError("invalid Zstandard-compressed skill archive") from exc
    if len(data)!=info.file_size or zlib.crc32(data)&0xffffffff != info.CRC:
        raise ValueError('archive size or checksum mismatch')
    return data
