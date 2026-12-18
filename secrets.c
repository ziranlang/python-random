/* CPython 3.13 secrets uses SystemRandom for every draw. Keep the distribution
 * and host entropy source in random.c and share the binary codecs and HMAC. */
#include "../python/py_common.h"
#include <zx.h>

#define DEFAULT_ENTROPY 32

static Value randbelow(Value rng, Value args) {
  static const char *const fields[] = {"exclusive_upper_bound"};
  Value kw;
  size_t n = py_split_args(args, &kw);
  if (n > 1) {
    py_throw("TypeError", "expected one argument");
  }
  py_validate_keywords(kw, n, fields, 1);
  Value bound = py_require_arg(args, n, 0, kw, fields[0]);
  if (zx_equal(zxv_typeof(bound), "boolean")) {
    bound = zx(zx_truth(bound) ? 1 : 0);
  }
  if (!zxv_is_number(bound)) {
    py_throw("TypeError", "expected an integer");
  }
  double value = zx_number(bound);
  if (value <= 0) {
    py_throw("ValueError", "Upper bound must be positive.");
  }
  if (value != floor(value)) {
    py_throw("AttributeError", "'float' object has no attribute 'bit_length'");
  }
  if (value > 9007199254740992.0) {
    py_throw("OverflowError", "randbelow result exceeds exact number precision");
  }
  return zx_method(rng, "randrange", bound);
}

static Value token_bytes(Value rng, Value args) {
  static const char *const fields[] = {"nbytes"};
  Value kw;
  size_t n = py_split_args(args, &kw);
  if (n > 1) {
    py_throw("TypeError", "expected at most one argument");
  }
  py_validate_keywords(kw, n, fields, 1);
  Value count = py_arg(args, n, 0, kw, fields[0], zx_null());
  return zx_method(rng, "randbytes", py_absent(count) ? zx(DEFAULT_ENTROPY) : count);
}

static Value token_text(Value state, Value args) {
  Value raw = token_bytes(zx_get(state, "rng"), args);
  Value encoded = zx_call(zx_get(state, "encode"), raw);
  size_t length;
  uint8_t *data = py_bytes_data(encoded, &length);
  while (length && data[length - 1] == '=') {
    length--;
  }
  Value result = py_str_n((const char *)data, length);
  free(data);
  return result;
}

static void zx_module_init(void) {
  Value system_random = zx_import("./random.c", "SystemRandom");
  Value rng = zx_call(system_random);
  Value hex = zx_import("ziran/python-binascii/binascii.c", "hexlify");
  Value url = zx_import("ziran/python-binascii/base64.c", "urlsafe_b64encode");
  zxv_export("SystemRandom", system_random, "{ (seed?: any): any; VERSION: number }");
  zxv_export("choice", zx_get(rng, "choice"), "(seq: any) => any");
  zxv_export("randbits", zx_get(rng, "getrandbits"), "(k: number) => number");
  zxv_export("randbelow", zxv_bind(randbelow, rng),
             "(exclusive_upper_bound: number) => number");
  zxv_export("DEFAULT_ENTROPY", zx(DEFAULT_ENTROPY), "number");
  zxv_export("token_bytes", zxv_bind(token_bytes, rng),
             "(nbytes?: number | null) => Uint8Array");
  zxv_export("token_hex", zxv_bind(token_text, zx_props("rng", rng, "encode", hex)),
             "(nbytes?: number | null) => string");
  zxv_export("token_urlsafe", zxv_bind(token_text, zx_props("rng", rng, "encode", url)),
             "(nbytes?: number | null) => string");
  zxv_export("compare_digest", zx_import("ziran/python/hmac.c", "compare_digest"),
             "(a: string | Uint8Array, b: string | Uint8Array) => boolean");
}
