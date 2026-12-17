"""Offline subprocess adapter for Patronus Studio's Wolf Defender Base."""

import hashlib
import json
import os
import stat
import sys
from pathlib import Path

MAX_REQUEST = 256 * 1024
MAX_TEXT = 32 * 1024
MAX_TOKENS = 512

# patronus-studio/wolf-defender-prompt-injection at 5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6
TOKENIZER = "tokenizer.json"
MODEL = "onnx/int8_int4_embeddings_x86/model.onnx"
ARTIFACTS = {
    TOKENIZER: (34_363_188, "609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f"),
    MODEL: (241_107_572, "7e8748dfd516bd2b8b755a4243158f695767dabcfc230010f2ff19d2a9b61bbb"),
}


def verified_artifact(root, name):
    size, digest = ARTIFACTS[name]
    # O_PATH lets us inspect the target without opening a device or FIFO for I/O.
    fd = os.open(root / name, os.O_PATH)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size != size:
            raise ValueError
        with open(f"/proc/self/fd/{fd}", "rb") as stream:
            data = stream.read(size + 1)
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError
        return data
    finally:
        os.close(fd)


def injection_score(text, root):
    import numpy as np
    import onnxruntime as ort
    from tokenizers import Tokenizer

    tokenizer = Tokenizer.from_str(verified_artifact(root, TOKENIZER).decode("utf-8"))
    tokenizer.no_truncation()
    tokenizer.no_padding()
    encoded = tokenizer.encode(text)
    if (not 2 < len(encoded.ids) <= MAX_TOKENS or encoded.overflowing
            or not all(encoded.attention_mask)):
        raise ValueError

    # Check the model receives every non-whitespace character, without user-supplied
    # special tokens. The pinned tokenizer still applies its own normalization.
    reserved = {index for index, token in tokenizer.get_added_tokens_decoder().items() if token.special}
    covered = bytearray(len(text))
    for index, special, (start, end) in zip(encoded.ids, encoded.special_tokens_mask,
                                             encoded.offsets, strict=True):
        if special:
            continue
        if index in reserved or not 0 <= start < end <= len(text):
            raise ValueError
        covered[start:end] = b"\1" * (end - start)
    if any(not marked and not ch.isspace() for ch, marked in zip(text, covered, strict=True)):
        raise ValueError

    options = ort.SessionOptions()
    options.intra_op_num_threads = 1
    options.inter_op_num_threads = 1
    options.log_severity_level = 4
    ort.disable_telemetry_events()
    session = ort.InferenceSession(verified_artifact(root, MODEL), sess_options=options,
                                   providers=["CPUExecutionProvider"])
    feeds = {"input_ids": np.asarray([encoded.ids], dtype=np.int64),
             "attention_mask": np.asarray([encoded.attention_mask], dtype=np.int64)}
    if {item.name for item in session.get_inputs()} != set(feeds):
        raise ValueError
    outputs = session.run(None, feeds)
    if len(outputs) != 1 or outputs[0].shape != (1, 2) or not np.isfinite(outputs[0]).all():
        raise ValueError
    logits = outputs[0][0].astype(np.float64)
    exp = np.exp(logits - logits.max())
    return float(exp[1] / exp.sum())  # config.json maps class 1 to INJECTION


def main():
    raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
    if not 0 < len(raw) <= MAX_REQUEST:
        return 1
    request = json.loads(raw.decode("utf-8"))
    if (type(request) is not dict or set(request) != {"version", "text"}
            or type(request["version"]) is not int or request["version"] != 1
            or type(request["text"]) is not str):
        return 1
    text = request["text"]
    data = text.encode("utf-8")
    if not 0 < len(data) <= MAX_TEXT or not text.strip():
        return 1
    score = injection_score(text, Path(sys.argv[1]))
    if not 0.0 <= score <= 1.0:
        return 1
    print(json.dumps({"version": 1, "coverage": "full",
                      "decision": "block" if score >= 0.5 else "allow",
                      "sha256": hashlib.sha256(data).hexdigest()}))
    return 0


if __name__ == "__main__":
    try:
        status = main()
    except Exception:
        # Never include paths, payloads or library diagnostics in a verdict.
        status = 1
    sys.exit(status)
