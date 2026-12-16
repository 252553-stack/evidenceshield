"""pHash: بصمة بصرية للصور، ومسافة هامنغ للمقارنة."""
import io

import imagehash
from PIL import Image


def compute_phash(image_bytes: bytes) -> str:
    return str(imagehash.phash(Image.open(io.BytesIO(image_bytes))))


def hamming(h1: str, h2: str) -> int:
    return imagehash.hex_to_hash(h1) - imagehash.hex_to_hash(h2)
