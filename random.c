#include "../crypto/sha512.h"
#include "../python/py_equal.h"
#include "../python/py_text.h"
#include <zx.h>

#include "../statistics/mt19937.h"

typedef struct {
  Value words;
  unsigned index;
  int system;
  int has_gauss;
  double gauss_next;
} RngState;

static uint32_t word_at(RngState *r, int i) {
  return (uint32_t)zx_number(zx_get(r->words, i));
}

static void rng_seed_words(RngState *r, const uint32_t *key, size_t length) {
  uint32_t state[ZIRAN_MT_WORDS];
  ziran_mt_seed(state, key, length);
  r->words = zx_array();
  for (int k = 0; k < ZIRAN_MT_WORDS; k++) {
    zx_set(r->words, k, state[k]);
  }
  r->index = ZIRAN_MT_WORDS;
  r->has_gauss = 0;
  r->gauss_next = 0;
}

// The host provides 128 random bits as a hexadecimal identifier. SystemRandom
// must request fresh entropy on every draw and never expose a restorable state.
static uint32_t system_word(void) {
  char *hex = py_cstr(zxv_random_id(), NULL);
  uint32_t value = 0;
  for (int i = 0; i < 8; i++) {
    value = (value << 4) | (uint32_t)(hex[i] <= '9' ? hex[i] - '0' : hex[i] - 'a' + 10);
  }
  free(hex);
  return value;
}

static uint32_t rng_next32(RngState *r) {
  if (r->system) {
    return system_word();
  }
  if (r->index >= ZIRAN_MT_WORDS) {
    uint32_t state[ZIRAN_MT_WORDS];
    for (int i = 0; i < ZIRAN_MT_WORDS; i++) {
      state[i] = word_at(r, i);
    }
    ziran_mt_twist(state);
    for (int i = 0; i < ZIRAN_MT_WORDS; i++) {
      zx_set(r->words, i, state[i]);
    }
    r->index = 0;
  }
  return ziran_mt_temper(word_at(r, r->index++));
}

static uint64_t rng_bits(RngState *r, int bits) {
  uint32_t low = rng_next32(r);
  if (bits <= 32) {
    return low >> (32 - bits);
  }
  uint32_t high = rng_next32(r) >> (64 - bits);
  return ((uint64_t)high << 32) | low;
}

static uint64_t rng_below(RngState *r, uint64_t n) {
  int bits = 0;
  for (uint64_t i = n; i; i >>= 1) {
    bits++;
  }
  uint64_t value;
  do {
    value = rng_bits(r, bits);
  } while (value >= n);
  return value;
}

static double rng_random(RngState *r) {
  uint32_t high = rng_next32(r) >> 5;
  uint32_t low = rng_next32(r) >> 6;
  return (high * 67108864.0 + low) / 9007199254740992.0;
}

static void rng_load(Value self, RngState *r) {
  r->system = zx_truth(zx_get(self, "_system"));
  r->words = zx_get(self, "_s");
  r->index = (unsigned)zx_number(zx_get(self, "_index"));
  r->has_gauss = zx_truth(zx_get(self, "_hg"));
  r->gauss_next = zx_number(zx_get(self, "_gn"));
}

static void rng_save(Value self, const RngState *r) {
  zx_set(self, "_s", r->words);
  zx_set(self, "_index", r->index);
  zx_set(self, "_hg", zx_bool(r->has_gauss));
  zx_set(self, "_gn", r->gauss_next);
}

// CPython seeds non-integral floats from the numeric hash. A binary float
// is an integer mantissa times a power of two, reduced modulo 2^61 - 1.
static uint64_t float_seed(double value) {
  if (!isfinite(value)) {
    py_throw("ValueError", "seed must be finite");
  }
  int exponent;
  double fraction = frexp(fabs(value), &exponent);
  uint64_t bits = (uint64_t)ldexp(fraction, 53);
  int shift = ((exponent - 53) % 61 + 61) % 61;
  uint64_t mask = (1ULL << 61) - 1;
  uint64_t hash = ((bits << shift) & mask) | (bits >> (61 - shift));
  return value < 0 ? 0ULL - (hash == 1 ? 2 : hash) : hash;
}

// Version 2 treats the original bytes followed by SHA-512 as one big-endian
// integer. MT initialization reads that integer one little-endian limb at a
// time, omitting only complete leading zero words.
static void rng_seed_text(RngState *r, Value value) {
  size_t n;
  uint8_t *data =
      zxv_is_string(value) ? (uint8_t *)py_cstr(value, &n) : py_bytes_data(value, &n);
  uint8_t digest[64];
  zx_sha512_bytes(data, n, digest);
  size_t count = (n + 67) / 4;
  uint32_t *words = calloc(count, sizeof *words);
  if (!words) {
    free(data);
    py_throw("RuntimeError", "out of memory");
  }
  for (size_t i = 0; i < n + 64; i++) {
    uint32_t byte = i < 64 ? digest[63 - i] : data[n + 63 - i];
    words[i / 4] |= byte << (8 * (i % 4));
  }
  free(data);
  while (count > 1 && !words[count - 1]) {
    count--;
  }
  rng_seed_words(r, words, count);
  free(words);
}

static uint64_t rng_legacy_seed(Value value) {
  int text = zxv_is_string(value);
  Value units = py_to_array(value);
  uint64_t seed = 0;
  for (int i = 0; i < zx_length(units); i++) {
    Value item = zx_get(units, i);
    uint32_t code = text ? (uint32_t)zx_char_code(item, 0) : (uint32_t)zx_number(item);
    if (text && zx_length(item) == 2) {
      code = 65536 + ((code - 0xd800) << 10) + (uint32_t)zx_char_code(item, 1) - 0xdc00;
    }
    if (!i) {
      seed = (uint64_t)code << 7;
    }
    seed = (1000003ULL * seed) ^ code;
  }
  return seed ^ (uint64_t)zx_length(units);
}

static zx_value rng_seed(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  if (zx_truth(zx_get(self, "_system"))) {
    return zx_null();
  }
  zx_value a = py_arg(args, n, 0, kw, "a", zxv_null());
  uint64_t seed = 0;
  if (py_absent(a)) {
    seed = (uint64_t)system_word() << 32;
    seed |= system_word();
  } else if (zxv_is_number(a) || py_is_float(a)) {
    double value = zx_number(a);
    seed = floor(value) == value && fabs(value) < 18446744073709551616.0
               ? (uint64_t)fabs(value)
               : float_seed(value);
  } else if (zx_equal(zxv_typeof(a), "boolean")) {
    seed = zx_truth(a);
  } else if (zxv_is_string(a) || py_is_bytes(a)) {
    Value version = py_arg(args, n, 1, kw, "version", zx(2));
    if (zx_equal(version, 2)) {
      RngState state;
      rng_seed_text(&state, a);
      rng_save(self, &state);
      return zx_null();
    }
    if (!zx_equal(version, 1)) {
      py_throw("ValueError", "unknown seed version");
    }
    seed = rng_legacy_seed(a);
  } else {
    py_throw("TypeError", "expected a number, str, bytes, bytearray, or None");
  }
  RngState r;
  uint32_t words[2] = {(uint32_t)seed, (uint32_t)(seed >> 32)};
  rng_seed_words(&r, words, words[1] ? 2 : 1);
  rng_save(self, &r);
  return zxv_null();
}

/* Python's class of floats, or absent for the other languages. */
static Value rng_factory, rng_wide;

static Value draw_float(double value) {
  return zx_equal(zxv_typeof(rng_factory), "function") ? zx_call(rng_factory, value)
                                                       : zx(value);
}

static zx_value rng_random_fn(zx_value self, zx_value args) {
  (void)args;
  RngState r;
  rng_load(self, &r);
  double v = rng_random(&r);
  rng_save(self, &r);
  return draw_float(v);
}

static int is_big(Value value) {
  return zx_equal(zxv_typeof(value), "bigint");
}

static long long draw_integer(Value value) {
  if (is_big(value)) {
    char *digits = py_cstr(zxv_to_string(value), NULL);
    long long number = strtoll(digits, NULL, 10);
    free(digits);
    if (number == LLONG_MAX || number == LLONG_MIN) {
      py_throw("OverflowError", "random integers are limited to 63 bits");
    }
    return number;
  }
  if (py_is_float(value) || !py_is_real(value)) {
    py_throw_val("TypeError", zx_join("'", py_type_name(value),
                                      "' object cannot be interpreted as an integer"));
  }
  return (long long)zx_number(value);
}

/* Python's integers stay exact above 2**53. */
static Value whole_number(long long value) {
  if ((value > 9007199254740991LL || value < -9007199254740991LL) &&
      zx_equal(zxv_typeof(rng_wide), "function")) {
    char digits[32];
    snprintf(digits, sizeof digits, "%lld", value);
    return zx_call(rng_wide, digits);
  }
  return zx((double)value);
}

static Value draw_arg(Value args, const char *name) {
  const char *const names[] = {name};
  Value kw;
  size_t n = py_split_args(args, &kw);
  if (n > 1) {
    py_throw("TypeError", "expected one argument");
  }
  py_validate_keywords(kw, n, names, 1);
  return py_require_arg(args, n, 0, kw, name);
}

static double draw_size(Value args, const char *name) {
  Value value = draw_arg(args, name);
  if (zx_equal(zxv_typeof(value), "boolean")) {
    return zx_truth(value) ? 1 : 0;
  }
  if (!zxv_is_number(value) || floor(zx_number(value)) != zx_number(value)) {
    py_throw("TypeError", "expected an integer");
  }
  return zx_number(value);
}

static zx_value rng_getrandbits(zx_value self, zx_value args) {
  double bits = draw_size(args, "k");
  if (bits < 0) {
    py_throw("ValueError", "number of bits must be non-negative");
  }
  if (bits == 0) {
    return zxv_number(0);
  }
  RngState r;
  rng_load(self, &r);
  if (bits > 53) {
    if (!zx_equal(zxv_typeof(rng_wide), "function")) {
      py_throw("OverflowError", "getrandbits result exceeds exact number precision");
    }
    /* The first word has the lowest bits. */
    Value digits = zx("");
    for (double left = bits; left > 0; left -= 32) {
      uint32_t word = rng_next32(&r) >> (left < 32 ? 32 - (int)left : 0);
      char text[16];
      snprintf(text, sizeof text, "%08x", (unsigned)word);
      digits = zx_join(text, digits);
    }
    rng_save(self, &r);
    return zx_call(rng_wide, zx_join("0x", digits));
  }
  uint64_t v = rng_bits(&r, (int)bits);
  rng_save(self, &r);
  return zxv_number((double)v);
}

static zx_value rng_randrange(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  long long start = draw_integer(py_require_arg(args, n, 0, kw, "start"));
  zx_value stop_v = py_arg(args, n, 1, kw, "stop", zxv_null());
  long long step = draw_integer(py_arg(args, n, 2, kw, "step", zxv_number(1)));
  long long stop = 0;
  if (py_absent(stop_v)) {
    stop = start;
    start = 0;
  } else {
    stop = draw_integer(stop_v);
  }
  if (step == 0) {
    py_throw("ValueError", "zero step for randrange()");
  }
  long long width = stop - start;
  long long count = step > 0 ? (width + step - 1) / step : (width + step + 1) / step;
  if (count <= 0) {
    py_throw_val(
        "ValueError",
        py_absent(stop_v)
            ? zx("empty range for randrange()")
            : zx_join("empty range in randrange(", zxv_to_string(whole_number(start)),
                      ", ", zxv_to_string(whole_number(stop)),
                      step == 1 ? zx("")
                                : zx_join(", ", zxv_to_string(whole_number(step))),
                      ")"));
  }
  RngState r;
  rng_load(self, &r);
  uint64_t idx = rng_below(&r, count);
  rng_save(self, &r);
  return whole_number(start + (long long)idx * step);
}

static zx_value rng_randint(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  long long a = draw_integer(py_require_arg(args, n, 0, kw, "a"));
  long long b = draw_integer(py_require_arg(args, n, 1, kw, "b"));
  return rng_randrange(self, zxv_list(whole_number(a), whole_number(b + 1)));
}

static zx_value rng_uniform(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  double a = zxv_as_number(py_require_arg(args, n, 0, kw, "a"));
  double b = zxv_as_number(py_require_arg(args, n, 1, kw, "b"));
  RngState r;
  rng_load(self, &r);
  double u = rng_random(&r);
  rng_save(self, &r);
  return draw_float(a + (b - a) * u);
}

static zx_value rng_gauss(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  double mu = zxv_as_number(py_arg(args, n, 0, kw, "mu", zxv_number(0.0)));
  double sigma = zxv_as_number(py_arg(args, n, 1, kw, "sigma", zxv_number(1.0)));
  RngState r;
  rng_load(self, &r);
  double z;
  if (r.has_gauss) {
    z = r.gauss_next;
    r.has_gauss = 0;
  } else {
    double ang = 2 * M_PI * rng_random(&r);
    double mag = sqrt(-2 * log(1 - rng_random(&r)));
    z = mag * cos(ang);
    r.gauss_next = mag * sin(ang);
    r.has_gauss = 1;
  }
  rng_save(self, &r);
  return draw_float(mu + z * sigma);
}

static zx_value rng_expovariate(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  double lambd = zxv_as_number(py_arg(args, n, 0, kw, "lambd", zxv_number(1.0)));
  if (lambd == 0.0) {
    py_throw("ZeroDivisionError", "lambd cannot be zero");
  }
  RngState r;
  rng_load(self, &r);
  double u = 1.0 - rng_random(&r);
  rng_save(self, &r);
  return draw_float(-log(u) / lambd);
}

/* choice indexes the original sequence. Materializing arbitrary iterables
 * would consume generators, choose dictionary keys and expand large ranges. */
static Value rng_choice(Value self, Value args) {
  Value seq = draw_arg(args, "seq");
  if (py_absent(seq)) {
    py_throw("TypeError", "object of type 'NoneType' has no len()");
  }
  if (zxv_is_string(seq)) {
    seq = py_to_array(seq); // Index Unicode code points, not UTF-16 units.
  }
  int indexed = !py_absent(zx_get(seq, "__len__"));
  int mapping = !indexed && py_is_map(seq);
  double size;
  if (indexed) {
    size = zx_number(zx_method(seq, "__len__"));
  } else if (zxv_is_array(seq) || py_is_bytes(seq)) {
    size = zx_length(seq);
  } else if (zxv_is_number(zx_get(seq, "size"))) {
    size = zx_number(zx_get(seq, "size"));
  } else {
    py_throw("TypeError", "expected a sequence with a length");
  }
  if (size < 0) {
    py_throw("ValueError", "__len__() should return >= 0");
  }
  if (size == 0) {
    py_throw("IndexError", "Cannot choose from an empty sequence");
  }
  if (size != floor(size)) {
    py_throw("TypeError", "expected integer length");
  }
  if (size > 9007199254740992.0) {
    py_throw("OverflowError", "sequence length exceeds exact number precision");
  }
  RngState r;
  rng_load(self, &r);
  Value index = zxv_number((double)rng_below(&r, (uint64_t)size));
  rng_save(self, &r);
  if (indexed && !py_absent(zx_get(seq, "__getitem__"))) {
    return zx_method(seq, "__getitem__", index);
  }
  if (mapping) {
    if (!zx_truth(zx_method(seq, "has", index))) {
      py_throw_val("KeyError", index);
    }
    return zx_method(seq, "get", index);
  }
  if (!zxv_is_array(seq) && !py_is_bytes(seq)) {
    py_throw("TypeError", "object is not subscriptable");
  }
  return zx_get(seq, index);
}

static zx_value rng_choices(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value pop = py_to_array(py_require_arg(args, n, 0, kw, "population"));
  zx_value weights = py_arg(args, n, 1, kw, "weights", zxv_null());
  int k = (int)zxv_as_number(py_arg(args, n, 2, kw, "k", zxv_number(1)));
  Value cumulative = py_arg(args, n, 3, kw, "cum_weights", zx_null());
  if (!py_absent(cumulative)) {
    if (!py_absent(weights)) {
      py_throw("TypeError", "cannot specify both weights and cumulative weights");
    }
    weights = cumulative;
  }
  size_t plen = (size_t)zxv_length(pop);
  if (k <= 0 && py_absent(weights)) {
    return zx_array();
  }
  if (plen == 0) {
    if (py_absent(weights)) {
      /* CPython takes a number before it looks at the population. */
      RngState used;
      rng_load(self, &used);
      rng_random(&used);
      rng_save(self, &used);
    }
    py_throw("IndexError", "list index out of range");
  }
  zx_value out = zxv_array();
  RngState r;
  rng_load(self, &r);
  if (py_absent(weights)) {
    for (int i = 0; i < k; i++) {
      size_t idx = (size_t)floor(rng_random(&r) * (double)plen);
      if (idx >= plen) {
        idx = plen - 1;
      }
      zxv_set(out, zxv_number((double)i), zxv_get(pop, zxv_number((double)idx)));
    }
  } else {
    zx_value w = py_to_array(weights);
    if ((size_t)zxv_length(w) != plen) {
      py_throw("ValueError", "weights length mismatch");
    }
    double *cum = (double *)malloc(plen * sizeof(double));
    double total = 0.0;
    for (size_t i = 0; i < plen; i++) {
      total = (py_absent(cumulative) ? total : 0) + zx_number(zx_get(w, i));
      cum[i] = total;
    }
    if (!(total > 0) || !isfinite(total)) {
      free(cum);
      py_throw("ValueError", "total weight must be positive and finite");
    }
    for (int i = 0; i < k; i++) {
      double target = rng_random(&r) * total;
      size_t lo = 0, hi = plen - 1;
      while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (target < cum[mid]) {
          hi = mid;
        } else {
          lo = mid + 1;
        }
      }
      zxv_set(out, zxv_number((double)i), zxv_get(pop, zxv_number((double)lo)));
    }
    free(cum);
  }
  rng_save(self, &r);
  return out;
}

static zx_value rng_shuffle(zx_value self, zx_value args) {
  zx_value x = zxv_get(args, zxv_number(0));
  size_t len = (size_t)zxv_length(x);
  RngState r;
  rng_load(self, &r);
  for (size_t i = len; i > 1; i--) {
    size_t j = (size_t)rng_below(&r, i);
    zx_value tmp = zxv_get(x, zxv_number((double)(i - 1)));
    zxv_set(x, zxv_number((double)(i - 1)), zxv_get(x, zxv_number((double)j)));
    zxv_set(x, zxv_number((double)j), tmp);
  }
  rng_save(self, &r);
  return zxv_null();
}

// Sampling indices avoids expanding populations with repeated elements. Use a
// shrinking pool for dense samples, and reject repeats for sparse ones. The
// choice of algorithm also determines how many MT words are consumed.
static Value rng_sample(Value self, Value args) {
  Value kw;
  size_t n = py_split_args(args, &kw);
  Value given = py_require_arg(args, n, 0, kw, "population");
  if (py_is_set(given) || py_is_map(given)) {
    py_throw("TypeError", "Population must be a sequence.  For dicts or sets, use "
                          "sorted(d).");
  }
  Value pop = py_to_array(given);
  double requested = zx_number(py_require_arg(args, n, 1, kw, "k"));
  Value counts = py_arg(args, n, 2, kw, "counts", zx_null());
  size_t len = (size_t)zx_length(pop);
  Value cumulative = zx_null();
  if (!py_absent(counts)) {
    counts = py_to_array(counts);
    if ((size_t)zx_length(counts) != len) {
      py_throw("ValueError", "counts length mismatch");
    }
    double total = 0;
    cumulative = zx_array();
    for (size_t i = 0; i < len; i++) {
      Value count = zx_get(counts, i);
      if (!zxv_is_number(count) || floor(zx_number(count)) != zx_number(count)) {
        py_throw("TypeError", "counts must be integers");
      }
      total += zx_number(count);
      zx_set(cumulative, i, total);
    }
    if (total < 0) {
      py_throw("ValueError", "counts must be non-negative");
    }
    if (total > 9007199254740991.0) {
      py_throw("OverflowError", "population too large");
    }
    len = (size_t)total;
  }
  if (requested != floor(requested)) {
    py_throw("TypeError", "sample size must be an integer");
  }
  if (requested < 0 || requested > len) {
    py_throw("ValueError", "Sample larger than population or is negative");
  }
  size_t k = (size_t)requested, threshold = 21;
  if (k > 5) {
    size_t table = 4;
    while (table < 3 * k) {
      table *= 4;
    }
    threshold += table;
  }
  Value seen = zx_object(), pool = zx_array(), out = zx_array();
  if (len <= threshold) {
    for (size_t i = 0; i < len; i++) {
      zx_set(pool, i, i);
    }
  }
  RngState r;
  rng_load(self, &r);
  for (size_t i = 0; i < k; i++) {
    size_t index;
    if (len <= threshold) {
      size_t j = (size_t)rng_below(&r, len - i);
      index = (size_t)zx_number(zx_get(pool, j));
      zx_set(pool, j, zx_get(pool, len - i - 1));
    } else {
      do {
        index = (size_t)rng_below(&r, len);
      } while (zx_truth(zx_get(seen, index)));
      zx_set(seen, index, zx_bool(1));
    }
    if (!py_absent(cumulative)) {
      size_t lo = 0, hi = (size_t)zx_length(cumulative) - 1;
      while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (index < zx_number(zx_get(cumulative, mid))) {
          hi = mid;
        } else {
          lo = mid + 1;
        }
      }
      index = lo;
    }
    zx_set(out, i, zx_get(pop, index));
  }
  rng_save(self, &r);
  return out;
}

static Value rng_state(Value self, Value args) {
  (void)args;
  if (zx_truth(zx_get(self, "_system"))) {
    py_throw("NotImplementedError", "System entropy source does not have state.");
  }
  Value words = py_list_copy(zx_get(self, "_s"));
  zxv_append(words, zx_get(self, "_index"));
  Value spare = zx_truth(zx_get(self, "_hg")) ? zx_get(self, "_gn") : zx_null();
  return py_tuple_from_array(zx_list(3, py_tuple_from_array(words), spare));
}

static Value rng_restore(Value self, Value args) {
  if (zx_truth(zx_get(self, "_system"))) {
    py_throw("NotImplementedError", "System entropy source does not have state.");
  }
  Value state = zx_get(args, 0), version = zx_get(state, 0), entries = zx_get(state, 1),
        spare = zx_get(state, 2);
  if (zx_length(state) != 3 || (!zx_equal(version, 2) && !zx_equal(version, 3)) ||
      zx_length(entries) != ZIRAN_MT_WORDS + 1) {
    py_throw("ValueError", "invalid state vector");
  }
  Value words = zx_array();
  for (int i = 0; i <= ZIRAN_MT_WORDS; i++) {
    double v = zx_number(zx_get(entries, i));
    if (i < ZIRAN_MT_WORDS && zx_equal(version, 2) && v < 0) {
      v += 4294967296.0;
    }
    if (v != floor(v) || v < 0 ||
        v > (i == ZIRAN_MT_WORDS ? ZIRAN_MT_WORDS : 4294967295.0)) {
      py_throw("ValueError", "invalid state");
    }
    if (i < ZIRAN_MT_WORDS) {
      zx_set(words, i, v);
    }
  }
  zx_set(self, "_s", words);
  zx_set(self, "_index", zx_get(entries, ZIRAN_MT_WORDS));
  zx_set(self, "_hg", zx_bool(!py_absent(spare)));
  zx_set(self, "_gn", py_absent(spare) ? zx(0) : spare);
  return zx_null();
}

static Value rng_randbytes(Value self, Value args) {
  double count = draw_size(args, "n");
  if (count < 0) {
    py_throw("ValueError", zx_truth(zx_get(self, "_system"))
                               ? "negative argument not allowed"
                               : "number of bits must be non-negative");
  }
  if (count > 2147483647) {
    py_throw("OverflowError", "byte count exceeds buffer capacity");
  }
  int n = (int)count;
  Value bytes = zxv_new_bytes(zx(n));
  RngState r;
  rng_load(self, &r);
  for (int i = 0; i < n;) {
    int size = n - i > 4 ? 4 : n - i;
    uint32_t part = rng_next32(&r) >> (32 - size * 8);
    for (int j = 0; j < size; j++) {
      zx_set(bytes, i++, (part >> (8 * j)) & 255U);
    }
  }
  rng_save(self, &r);
  return bytes;
}

// Kinderman-Monahan ratio of uniforms. This consumes a different stream
// than the Box-Muller pair cached by gauss().
static double normal_draw(RngState *r) {
  for (;;) {
    double u = rng_random(r) - 0.5;
    double v = 1 - rng_random(r);
    double z = (4 * exp(-.5) / sqrt(2)) * u / v;
    if (z * z * 0.25 <= -log(v)) {
      return z;
    }
  }
}

static double gamma_draw(RngState *r, double alpha) {
  if (alpha == 1) {
    return -log(1 - rng_random(r));
  }
  if (alpha < 1) {
    // Kennedy and Gentle's GS method for shapes below one.
    double bound = (exp(1) + alpha) / exp(1);
    for (;;) {
      double p = bound * rng_random(r);
      double x = p <= 1 ? pow(p, 1 / alpha) : -log((bound - p) / alpha);
      if (rng_random(r) <= (p <= 1 ? exp(-x) : pow(x, alpha - 1))) {
        return x;
      }
    }
  }
  // Cheng's rejection sampler for shapes above one.
  double a = sqrt(2 * alpha - 1);
  for (;;) {
    double u = rng_random(r);
    if (u <= 1e-7 || u >= .9999999) {
      continue;
    }
    double v = log(u / (1 - u)) / a;
    double x = alpha * exp(v), z = u * u * (1 - rng_random(r));
    double test = alpha - log(4) + (alpha + a) * v - x;
    if (test + 1 + log(4.5) >= 4.5 * z || test >= log(z)) {
      return x;
    }
  }
}

static double von_mises(RngState *r, double mu, double kappa) {
  if (!isfinite(kappa)) {
    py_throw("ValueError", "kappa must be finite");
  }
  if (kappa <= 1e-6) {
    return 2 * M_PI * rng_random(r);
  }
  double s = 0.5 / kappa, radius = s + sqrt(1 + s * s);
  for (;;) {
    double z = cos(M_PI * rng_random(r)), d = z / (radius + z);
    double u = rng_random(r);
    if (u < 1 - d * d || u <= (1 - d) * exp(d)) {
      double q = 1 / radius, angle = acos((q + z) / (1 + q * z));
      double x = fmod(mu + (rng_random(r) > .5 ? angle : -angle), 2 * M_PI);
      return x < 0 ? x + 2 * M_PI : x;
    }
  }
}

static double binomial_draw(RngState *r, double n, double p) {
  if (n < 0 || !isfinite(n) || n != floor(n)) {
    py_throw("ValueError", "n must be a nonnegative integer");
  }
  if (!(p >= 0 && p <= 1)) {
    py_throw("ValueError", "p must be between 0 and 1");
  }
  if (p == 1 || p == 0) {
    return n * p;
  }
  if (n == 1) {
    return rng_random(r) < p;
  }
  if (p > .5) {
    return n - binomial_draw(r, n, 1 - p);
  }
  if (n * p < 10) {
    // Devroye's geometric waiting times for sparse successes.
    double c = log2(1 - p), trials = 0, successes = 0;
    if (c == 0) {
      return 0;
    }
    for (;;) {
      trials += 1 + floor(log2(rng_random(r)) / c);
      if (trials > n) {
        return successes;
      }
      successes++;
    }
  }
  // Hörmann's transformed rejection with squeeze (BTRS).
  double sd = sqrt(n * p * (1 - p)), b = 1.15 + 2.53 * sd,
         a = -.0873 + .0248 * b + .01 * p;
  double mode = floor((n + 1) * p), h = lgamma(mode + 1) + lgamma(n - mode + 1);
  for (;;) {
    double u = rng_random(r) - .5, t = .5 - fabs(u);
    if (t == 0) {
      continue;
    }
    double k = floor((2 * a / t + b) * u + n * p + .5);
    if (k < 0 || k > n) {
      continue;
    }
    double v = rng_random(r);
    if (t >= .07 && v <= .92 - 4.2 / b) {
      return k;
    }
    double limit =
        h - lgamma(k + 1) - lgamma(n - k + 1) + (k - mode) * log(p / (1 - p));
    if (log(v * ((2.83 + 5.1 / b) * sd) / (a / (t * t) + b)) <= limit) {
      return k;
    }
  }
}

static Value rng_distribution(Value ctx, Value args) {
  Value self = zx_get(ctx, 0), name = zx_get(ctx, 1), kw;
  size_t n = py_split_args(args, &kw);
  RngState r;
  rng_load(self, &r);
  double x;
  if (zx_equal(name, "triangular")) {
    double lo = zx_number(py_arg(args, n, 0, kw, "low", zx(0))),
           hi = zx_number(py_arg(args, n, 1, kw, "high", zx(1)));
    Value mode = py_arg(args, n, 2, kw, "mode", zx_null());
    double u = rng_random(&r),
           c = py_absent(mode) || hi == lo ? .5 : (zx_number(mode) - lo) / (hi - lo);
    x = u > c ? hi + (lo - hi) * sqrt((1 - u) * (1 - c)) : lo + (hi - lo) * sqrt(u * c);
  } else if (zx_equal(name, "normalvariate") || zx_equal(name, "lognormvariate")) {
    int logarithmic = zx_equal(name, "lognormvariate");
    double mu = zx_number(logarithmic ? py_require_arg(args, n, 0, kw, "mu")
                                      : py_arg(args, n, 0, kw, "mu", zx(0)));
    double sigma = zx_number(logarithmic ? py_require_arg(args, n, 1, kw, "sigma")
                                         : py_arg(args, n, 1, kw, "sigma", zx(1)));
    x = mu + sigma * normal_draw(&r);
    if (logarithmic) {
      x = exp(x);
    }
  } else if (zx_equal(name, "binomialvariate")) {
    x = binomial_draw(&r, zx_number(py_arg(args, n, 0, kw, "n", zx(1))),
                      zx_number(py_arg(args, n, 1, kw, "p", zx(.5))));
  } else if (zx_equal(name, "vonmisesvariate")) {
    x = von_mises(&r, zx_number(py_require_arg(args, n, 0, kw, "mu")),
                  zx_number(py_require_arg(args, n, 1, kw, "kappa")));
  } else {
    double a = zx_number(py_require_arg(args, n, 0, kw, "alpha"));
    if (zx_equal(name, "paretovariate")) {
      if (a == 0) {
        py_throw("ZeroDivisionError", "alpha cannot be zero");
      }
      x = pow(1 - rng_random(&r), -1 / a);
    } else {
      double b = zx_number(py_require_arg(args, n, 1, kw, "beta"));
      if (zx_equal(name, "weibullvariate")) {
        if (b == 0) {
          py_throw("ZeroDivisionError", "beta cannot be zero");
        }
        x = a * pow(-log(1 - rng_random(&r)), 1 / b);
      } else {
        if (!(a > 0 && b > 0) || !isfinite(a) || !isfinite(b)) {
          py_throw("ValueError", "alpha and beta must be positive");
        }
        x = gamma_draw(&r, a);
        if (zx_equal(name, "gammavariate")) {
          x *= b;
        } else if (x != 0) {
          x = x / (x + gamma_draw(&r, b));
        }
      }
    }
  }
  rng_save(self, &r);
  return zx_equal(name, "binomialvariate") ? zx(x) : draw_float(x);
}

static zx_value make_random(zx_value seed_arg, int system) {
  zx_value obj = zxv_object();
  zx_set(obj, "VERSION", 3);
  zx_set(obj, "_system", zx_bool(system));
  if (system) {
    zx_set(obj, "_index", 0);
    zx_set(obj, "_hg", zx_bool(0));
    zx_set(obj, "_gn", 0);
  } else {
    rng_seed(obj, py_absent(seed_arg) ? zxv_array() : zxv_list(seed_arg));
  }
  zx_set(obj, "getstate", zxv_bind(rng_state, obj));
  zx_set(obj, "setstate", zxv_bind(rng_restore, obj));
  zx_set(obj, "randbytes", zxv_bind(rng_randbytes, obj));
  zxv_set(obj, zxv_string("seed"), zxv_bind(rng_seed, obj));
  zxv_set(obj, zxv_string("random"), zxv_bind(rng_random_fn, obj));
  zxv_set(obj, zxv_string("getrandbits"), zxv_bind(rng_getrandbits, obj));
  zxv_set(obj, zxv_string("randrange"), zxv_bind(rng_randrange, obj));
  zxv_set(obj, zxv_string("randint"), zxv_bind(rng_randint, obj));
  zxv_set(obj, zxv_string("uniform"), zxv_bind(rng_uniform, obj));
  zxv_set(obj, zxv_string("gauss"), zxv_bind(rng_gauss, obj));
  const char *distributions[] = {
      "triangular",      "normalvariate",   "lognormvariate",
      "vonmisesvariate", "binomialvariate", "paretovariate",
      "gammavariate",    "betavariate",     "weibullvariate"};
  for (size_t i = 0; i < sizeof(distributions) / sizeof(distributions[0]); i++) {
    Value name = zx(distributions[i]);
    zx_set(obj, name, zxv_bind(rng_distribution, zx_list(obj, name)));
  }
  zxv_set(obj, zxv_string("expovariate"), zxv_bind(rng_expovariate, obj));
  zxv_set(obj, zxv_string("choice"), zxv_bind(rng_choice, obj));
  zxv_set(obj, zxv_string("choices"), zxv_bind(rng_choices, obj));
  zxv_set(obj, zxv_string("shuffle"), zxv_bind(rng_shuffle, obj));
  zxv_set(obj, zxv_string("sample"), zxv_bind(rng_sample, obj));
  return obj;
}

static zx_value random_ctor(zx_value ctx, zx_value args) {
  Value kw;
  size_t n = py_split_args(args, &kw);
  return make_random(py_arg(args, n, 0, kw, "x", zx_null()), zx_truth(ctx));
}

static Value python_numeric(Value unused, Value args) {
  (void)unused;
  rng_factory = zx_get(args, 0);
  rng_wide = zx_get(args, 1);
  return zx_object();
}

static void zx_module_init(void) {
  zxv_export("_python_numeric", zxv_bind(python_numeric, zx_undefined()));
  zx_value inst = make_random(zxv_null(), 0);
  Value ctor = zxv_bind(random_ctor, zx_bool(0)),
        system = zxv_bind(random_ctor, zx_bool(1));
  zx_set(ctor, "VERSION", 3);
  zx_set(system, "VERSION", 3);
  zxv_type_source("export declare const SystemRandom: any;\n");
  zxv_export("Random", ctor);
  zxv_export("SystemRandom", system);
  zxv_export("getstate", zx_get(inst, "getstate"));
  zxv_export("setstate", zx_get(inst, "setstate"));
  zxv_export("randbytes", zx_get(inst, "randbytes"));
  zxv_export("triangular", zx_get(inst, "triangular"));
  zxv_export("lognormvariate", zx_get(inst, "lognormvariate"));
  zxv_export("vonmisesvariate", zx_get(inst, "vonmisesvariate"));
  zxv_export("binomialvariate", zx_get(inst, "binomialvariate"));
  zxv_export("paretovariate", zx_get(inst, "paretovariate"));
  zxv_export("gammavariate", zx_get(inst, "gammavariate"));
  zxv_export("betavariate", zx_get(inst, "betavariate"));
  zxv_export("weibullvariate", zx_get(inst, "weibullvariate"));
  zxv_export("seed", zxv_get(inst, zxv_string("seed")));
  zxv_export("random", zxv_get(inst, zxv_string("random")));
  zxv_export("getrandbits", zxv_get(inst, zxv_string("getrandbits")));
  zxv_export("randrange", zxv_get(inst, zxv_string("randrange")));
  zxv_export("randint", zxv_get(inst, zxv_string("randint")));
  zxv_export("uniform", zxv_get(inst, zxv_string("uniform")));
  zxv_export("gauss", zxv_get(inst, zxv_string("gauss")));
  zxv_export("normalvariate", zxv_get(inst, zxv_string("normalvariate")));
  zxv_export("expovariate", zxv_get(inst, zxv_string("expovariate")));
  zxv_export("choice", zxv_get(inst, zxv_string("choice")));
  zxv_export("choices", zxv_get(inst, zxv_string("choices")));
  zxv_export("shuffle", zxv_get(inst, zxv_string("shuffle")));
  zxv_export("sample", zxv_get(inst, zxv_string("sample")));
}
