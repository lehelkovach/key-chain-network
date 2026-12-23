"""Patronus mandate profile (rung KC-2): the shared contracts format.

The vectors in ``tests/vectors/patronus_v1.json`` come from the
``computenet-cloud`` repository's ``packages/contracts`` (see
``tests/vectors/README.md``). Their key is RFC 8032 test key 1: public and
test-only.
"""

import base64
import copy
import json
import os
import shutil
import subprocess

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keychain import patronus
from keychain.errors import ValidationError

VECTORS_PATH = os.path.join(os.path.dirname(__file__), "vectors", "patronus_v1.json")
with open(VECTORS_PATH, "r", encoding="utf-8") as _handle:
    VECTORS = json.load(_handle)

#: RFC 8032 test key 1. Published, so test-only.
TEST_SEED = bytes.fromhex(VECTORS["testSeedHex"])
TEST_KEY = Ed25519PrivateKey.from_private_bytes(TEST_SEED)
TEST_KEY_ID = VECTORS["keyId"]

RECORDS = {entry["name"]: entry for entry in VECTORS["records"]}


def vector(name):
    return copy.deepcopy(RECORDS[name])


def signed(name="mandate", key=TEST_KEY):
    return patronus.sign_record(vector(name)["record"], key)


# -- the shared vectors ------------------------------------------------------


class TestVectors:
    def test_the_file_covers_every_record_type(self):
        types = {entry["record"]["type"] for entry in VECTORS["records"]}
        assert types == set(patronus.RECORD_TYPES)

    def test_the_test_key_id_reproduces(self):
        assert patronus.key_id_of(TEST_KEY.public_key()) == TEST_KEY_ID

    @pytest.mark.parametrize("name", sorted(RECORDS))
    def test_canonical_text(self, name):
        entry = vector(name)
        assert patronus.canonicalize(entry["record"]) == entry["canonical"]

    @pytest.mark.parametrize("name", sorted(RECORDS))
    def test_digest(self, name):
        entry = vector(name)
        assert patronus.digest(entry["record"]) == entry["digest"]

    @pytest.mark.parametrize("name", sorted(RECORDS))
    def test_signing_bytes(self, name):
        entry = vector(name)
        expected = base64.b64decode(entry["signingBytesBase64"])
        assert patronus.signing_bytes(entry["record"]) == expected
        # The signature member is never part of the signed bytes.
        assert patronus.signing_bytes(entry["signed"]) == expected

    @pytest.mark.parametrize("name", sorted(RECORDS))
    def test_signature_reproduces_exactly(self, name):
        # Ed25519 is deterministic, so the same key gives the same bytes.
        entry = vector(name)
        assert patronus.sign_record(entry["record"], TEST_KEY) == entry["signed"]

    @pytest.mark.parametrize("name", sorted(RECORDS))
    def test_signed_vector_verifies(self, name):
        result = patronus.verify_record(vector(name)["signed"], [TEST_KEY_ID])
        assert result.ok, result.reason
        assert result.to_dict() == {"ok": True}


# -- canonical JSON ----------------------------------------------------------


class TestCanonical:
    @pytest.mark.parametrize(
        "value",
        [
            1.0,
            0.5,
            float("nan"),
            None,
            {"a": None},
            [1, None],
            {1: "x"},
            {True: "x"},
            2 ** 53,
            -(2 ** 53),
            (1, 2),
            {1, 2},
            b"bytes",
            "\ud800",
            {"\udc00": 1},
            object(),
        ],
        ids=repr,
    )
    def test_values_outside_the_subset_are_refused(self, value):
        with pytest.raises(ValidationError):
            patronus.canonicalize(value)

    def test_a_cycle_is_refused(self):
        loop = []
        loop.append(loop)
        with pytest.raises(ValidationError):
            patronus.canonicalize(loop)

    def test_safe_integer_bounds_are_accepted(self):
        top = 2 ** 53 - 1
        assert patronus.canonicalize([top, -top, 0]) == "[%d,%d,0]" % (top, -top)

    def test_booleans_are_not_integers(self):
        assert patronus.canonicalize([True, False, 1]) == "[true,false,1]"

    def test_keys_sort_by_utf16_code_units(self):
        # U+1F600 is D83D DE00 in UTF-16, which sorts before U+E000; a code point
        # sort would put it last.
        value = {"\ue000": 1, "\U0001F600": 2, "b": 3, "a": 4}
        assert patronus.canonicalize(value) == (
            '{"a":4,"b":3,"\U0001F600":2,"\ue000":1}'
        )

    def test_strings_escape_like_json_stringify(self):
        value = "q\"b\\n\n t\t c\x01 d\x7f e\u2028 \u00e9"
        assert patronus.canonicalize(value) == (
            '"q\\"b\\\\n\\n t\\t c\\u0001 d\x7f e\u2028 \u00e9"'
        )

    def test_no_whitespace_and_nested_order(self):
        value = {"b": [{"z": 1, "y": {"k": "v"}}], "a": {}}
        assert patronus.canonicalize(value) == '{"a":{},"b":[{"y":{"k":"v"},"z":1}]}'

    def test_digest_prefix(self):
        assert patronus.digest({}) == (
            "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        )


class TestParse:
    def test_duplicate_keys_are_refused(self):
        with pytest.raises(ValidationError):
            patronus.parse_record('{"type":"Mandate","type":"Receipt"}')

    @pytest.mark.parametrize(
        "text", ['{"a":1.5}', '{"a":1e3}', '{"a":NaN}', '{"a":Infinity}', "[1]", "nope"]
    )
    def test_non_canonical_input_is_refused(self, text):
        with pytest.raises(ValidationError):
            patronus.parse_record(text)

    def test_a_signed_vector_round_trips(self):
        text = json.dumps(vector("receipt")["signed"])
        assert patronus.verify_record(patronus.parse_record(text), [TEST_KEY_ID]).ok


# -- signing and verification ------------------------------------------------


class TestSigning:
    def test_signing_bytes_carry_the_type_prefix(self):
        assert patronus.signing_bytes(vector("mandate")["record"]).startswith(
            b"patronus.v1.Mandate\n"
        )

    @pytest.mark.parametrize("bad_type", [None, "", "Man date", "Mandate\nX", "v1.Mandate", 7])
    def test_a_record_needs_a_plain_type(self, bad_type):
        record = vector("mandate")["record"]
        record["type"] = bad_type
        with pytest.raises(ValidationError):
            patronus.signing_bytes(record)

    def test_signing_does_not_change_the_input(self):
        record = vector("mandate")["record"]
        before = copy.deepcopy(record)
        patronus.sign_record(record, TEST_KEY)
        assert record == before

    def test_resigning_replaces_the_old_signature(self):
        other = Ed25519PrivateKey.generate()
        twice = patronus.sign_record(signed(), other)
        assert twice["signature"]["keyId"] == patronus.key_id_of(other.public_key())
        assert patronus.verify_record(twice, [twice["signature"]["keyId"]]).ok

    def test_key_id_round_trips(self):
        key = Ed25519PrivateKey.generate().public_key()
        key_id = patronus.key_id_of(key)
        assert key_id.startswith("ed25519:") and len(key_id) == 51
        assert patronus.key_id_of(patronus.public_key_from_key_id(key_id)) == key_id

    @pytest.mark.parametrize(
        "key_id",
        [
            "ed25519:short",
            "ed25519:" + "A" * 44,
            "x25519:" + "A" * 43,
            "ed25519:" + "A" * 42 + "B",  # non-zero padding bits: an alias
            "ed25519:" + "A" * 42 + "+",
        ],
    )
    def test_malformed_key_ids_are_refused(self, key_id):
        with pytest.raises(ValidationError):
            patronus.public_key_from_key_id(key_id)


class TestVerification:
    def test_a_changed_field_fails(self):
        record = signed()
        record["uses"] = record["uses"] + 1
        assert patronus.verify_record(record, [TEST_KEY_ID]).reason == "bad-signature"

    def test_a_changed_nested_field_fails(self):
        record = signed()
        record["scope"] = {"proposalDigest": "sha256:" + "0" * 64}
        assert patronus.verify_record(record, [TEST_KEY_ID]).reason == "bad-signature"

    def test_an_added_field_fails(self):
        record = signed()
        record["extra"] = "x"
        assert patronus.verify_record(record, [TEST_KEY_ID]).reason == "bad-signature"

    def test_a_signature_cannot_move_to_another_type(self):
        record = signed("receipt")
        record["type"] = "SnapshotManifest"
        assert patronus.verify_record(record, [TEST_KEY_ID]).reason == "bad-signature"

    def test_a_signature_over_another_prefix_fails(self):
        record = vector("mandate")["record"]
        body = patronus.signing_bytes(record)[len(b"patronus.v1.Mandate\n"):]
        wrong = TEST_KEY.sign(b"patronus.v1.Receipt\n" + body)
        record["signature"] = {
            "alg": "Ed25519",
            "keyId": TEST_KEY_ID,
            "value": base64.urlsafe_b64encode(wrong).decode().rstrip("="),
        }
        assert patronus.verify_record(record, [TEST_KEY_ID]).reason == "bad-signature"

    def test_an_untrusted_key_fails_even_with_a_valid_signature(self):
        other = Ed25519PrivateKey.generate()
        record = signed(key=other)
        assert patronus.verify_record(record, [TEST_KEY_ID]).reason == "untrusted-key"

    def test_an_empty_trust_list_trusts_nothing(self):
        assert patronus.verify_record(signed(), []).reason == "untrusted-key"

    def test_relabelling_the_key_id_fails(self):
        other = Ed25519PrivateKey.generate()
        record = signed(key=other)
        record["signature"]["keyId"] = TEST_KEY_ID
        assert patronus.verify_record(record, [TEST_KEY_ID]).reason == "bad-signature"

    def test_a_changed_signature_byte_fails(self):
        record = signed()
        value = record["signature"]["value"]
        record["signature"]["value"] = ("B" if value[0] == "A" else "A") + value[1:]
        assert not patronus.verify_record(record, [TEST_KEY_ID]).ok

    def test_an_unsigned_record_is_refused(self):
        result = patronus.verify_record(vector("mandate")["record"], [TEST_KEY_ID])
        assert (result.ok, result.reason) == (False, "unsigned")
        assert not result

    @pytest.mark.parametrize(
        "signature",
        [
            {"alg": "EdDSA"},
            {"alg": "RS256"},
            {"extra": "x"},
            {"value": "A" * 85},
            {"value": "A" * 86 + "="},
            {"value": "A" * 85 + "B"},  # non-zero padding bits: an alias
            {"keyId": "ed25519:nope"},
            "a string",
        ],
        ids=repr,
    )
    def test_a_malformed_signature_block_is_invalid(self, signature):
        record = signed()
        if isinstance(signature, dict):
            record["signature"].update(signature)
        else:
            record["signature"] = signature
        assert patronus.verify_record(record, [TEST_KEY_ID]).reason == "invalid"

    @pytest.mark.parametrize(
        "change",
        [
            {"type": "Certificate"},
            {"version": 2},
            {"uses": 1.0},
            {"audience": None},
        ],
        ids=repr,
    )
    def test_an_invalid_record_is_refused_not_raised(self, change):
        record = signed()
        record.update(change)
        assert patronus.verify_record(record, [TEST_KEY_ID]).reason == "invalid"

    def test_a_non_object_is_invalid(self):
        assert patronus.verify_record(["x"], [TEST_KEY_ID]).reason == "invalid"

    @pytest.mark.parametrize("trusted", [None, TEST_KEY_ID, {"k": TEST_KEY_ID}])
    def test_trusted_key_ids_must_be_an_explicit_collection(self, trusted):
        # A bare string would make "in" a substring test.
        with pytest.raises(TypeError):
            patronus.verify_record(signed(), trusted)


# -- the JavaScript reference verifier --------------------------------------

CONTRACTS_DIR = os.environ.get(
    "PATRONUS_CONTRACTS_DIR",
    "/home/user/computenet-cloud/packages/contracts",
)
CONTRACTS_INDEX = os.path.join(CONTRACTS_DIR, "src", "index.mjs")

JS_VERIFY = """
const [index, path, trusted] = process.argv.slice(1);
const { verifyRecord, canonicalize } = await import(index);
const fs = await import('node:fs');
const input = JSON.parse(fs.readFileSync(path, 'utf8'));
const out = input.record
  ? verifyRecord(input.record, { trustedKeyIds: [trusted] })
  : { canonical: canonicalize(input.value) };
console.log(JSON.stringify(out));
"""


@pytest.fixture(scope="module")
def node():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("node is not installed; cannot run the JS reference verifier")
    if not os.path.isfile(CONTRACTS_INDEX):
        pytest.skip(
            "packages/contracts not found at %s; set PATRONUS_CONTRACTS_DIR"
            % CONTRACTS_DIR
        )
    probe = subprocess.run(
        [executable, "--input-type=module", "-e",
         "await import(process.argv[1])", "file://" + CONTRACTS_INDEX],
        capture_output=True, text=True, check=False,
    )
    if probe.returncode != 0:
        pytest.skip("the JS contracts package does not load: %s" % probe.stderr.strip()[-300:])
    return executable


def run_js(node, tmp_path, payload, trusted=""):
    path = tmp_path / "input.json"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    completed = subprocess.run(
        [node, "--input-type=module", "-e", JS_VERIFY,
         "file://" + CONTRACTS_INDEX, str(path), trusted],
        capture_output=True, text=True, check=False, cwd=str(tmp_path),
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


class TestJavaScriptInterop:
    @pytest.mark.parametrize("name", sorted(RECORDS))
    def test_python_signed_records_verify_in_js(self, node, tmp_path, name):
        key = Ed25519PrivateKey.generate()
        record = patronus.sign_record(vector(name)["record"], key)
        out = run_js(node, tmp_path, {"record": record}, patronus.key_id_of(key.public_key()))
        assert out == {"ok": True}

    def test_a_record_changed_after_python_signs_fails_in_js(self, node, tmp_path):
        key = Ed25519PrivateKey.generate()
        record = patronus.sign_record(vector("mandate")["record"], key)
        record["uses"] += 1
        out = run_js(node, tmp_path, {"record": record}, patronus.key_id_of(key.public_key()))
        assert out == {"ok": False, "reason": "bad-signature"}

    def test_canonical_text_agrees_on_awkward_input(self, node, tmp_path):
        value = {
            "\ue000": "\u2028\x01\x7f\"\\",
            "\U0001F600": [True, False, 0, -(2 ** 53 - 1)],
            "": {"\u00e9": "\U0001F600"},
        }
        out = run_js(node, tmp_path, {"value": value})
        assert out["canonical"] == patronus.canonicalize(value)
