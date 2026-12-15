#include "py_common.h"
#include <zx.h>

/* MT19937, with Python's little-endian array initialization for integer
   seeds. Keep the 624 words on the Python object between draws. */
#define MT_SIZE 624

typedef struct {
  Value words;
  unsigned index;
  int has_gauss;
  double gauss_next;
} RngState;

static uint32_t word_at(RngState *r, int i) {
  return (uint32_t)zx_number(zx_get(r->words, i));
}

static void rng_seed_u64(RngState *r, uint64_t seed) {
  uint32_t state[MT_SIZE];
  state[0] = 19650218;
  for (int i = 1; i < MT_SIZE; i++) {
    uint32_t last = state[i - 1];
    state[i] = 1812433253U * (last ^ (last >> 30)) + i;
  }
  unsigned i = 1, j = 0;
  unsigned length = seed >> 32 ? 2 : 1;
  for (int pass = 0; pass < 2; pass++) {
    for (int step = 0; step < MT_SIZE - pass; step++) {
      uint32_t prev = state[i - 1];
      uint32_t factor = pass ? 1566083941U : 1664525U;
      uint32_t delta = pass ? 0U - i : (uint32_t)(seed >> (j * 32)) + j;
      state[i] = (state[i] ^ ((prev ^ (prev >> 30)) * factor)) + delta;
      if (++i == MT_SIZE) {
        state[0] = state[MT_SIZE - 1];
        i = 1;
      }
      j = (j + 1) % length;
    }
  }
  state[0] = 0x80000000U;
  r->words = zx_array();
  for (int k = 0; k < MT_SIZE; k++) {
    zx_set(r->words, k, state[k]);
  }
  r->index = MT_SIZE;
  r->has_gauss = 0;
  r->gauss_next = 0;
}

static uint32_t rng_next32(RngState *r) {
  if (r->index >= MT_SIZE) {
    for (int i = 0; i < MT_SIZE; i++) {
      uint32_t pair =
          (word_at(r, i) & 0x80000000U) | (word_at(r, (i + 1) % MT_SIZE) & 0x7fffffffU);
      uint32_t next = word_at(r, (i + 397) % MT_SIZE) ^ (pair >> 1);
      if (pair & 1) {
        next ^= 0x9908b0dfU;
      }
      zx_set(r->words, i, next);
    }
    r->index = 0;
  }
  uint32_t x = word_at(r, r->index++);
  x ^= x >> 11;
  x ^= (x << 7) & 0x9d2c5680U;
  x ^= (x << 15) & 0xefc60000U;
  return x ^ (x >> 18);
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

static zx_value rng_seed(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value a = py_arg(args, n, 0, kw, "a", zxv_null());
  uint64_t seed = 0;
  if (py_absent(a)) {
    seed = (uint64_t)zxv_now();
  } else if (zxv_is_number(a)) {
    seed = (uint64_t)fabs(zxv_as_number(a));
  } else {
    char *s = py_cstr(a, NULL);
    seed = 14695981039346656037ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
      seed = (seed ^ *p) * 1099511628211ULL;
    }
    free(s);
  }
  RngState r;
  rng_seed_u64(&r, seed);
  rng_save(self, &r);
  return zxv_null();
}

static zx_value rng_random_fn(zx_value self, zx_value args) {
  (void)args;
  RngState r;
  rng_load(self, &r);
  double v = rng_random(&r);
  rng_save(self, &r);
  return zxv_number(v);
}

static zx_value rng_getrandbits(zx_value self, zx_value args) {
  int k = (int)zxv_as_number(zxv_get(args, zxv_number(0)));
  if (k < 0) {
    py_throw("ValueError", "number of bits must be non-negative");
  }
  if (k == 0) {
    return zxv_number(0);
  }
  if (k > 53) {
    py_throw("OverflowError", "getrandbits result exceeds exact number precision");
  }
  RngState r;
  rng_load(self, &r);
  uint64_t v = rng_bits(&r, k);
  rng_save(self, &r);
  return zxv_number((double)v);
}

static zx_value rng_randrange(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  long long start = (long long)zxv_as_number(py_require_arg(args, n, 0, kw, "start"));
  zx_value stop_v = py_arg(args, n, 1, kw, "stop", zxv_null());
  long long step =
      (long long)zxv_as_number(py_arg(args, n, 2, kw, "step", zxv_number(1)));
  long long stop = 0;
  if (py_absent(stop_v)) {
    stop = start;
    start = 0;
  } else {
    stop = (long long)zxv_as_number(stop_v);
  }
  if (step == 0) {
    py_throw("ValueError", "zero step for randrange()");
  }
  long long width = stop - start;
  long long count = step > 0 ? (width + step - 1) / step : (width + step + 1) / step;
  if (count <= 0) {
    py_throw("ValueError", "empty range for randrange()");
  }
  RngState r;
  rng_load(self, &r);
  uint64_t idx = rng_below(&r, count);
  if ((long long)idx >= count) {
    idx = (uint64_t)(count - 1);
  }
  rng_save(self, &r);
  return zxv_number((double)(start + (long long)idx * step));
}

static zx_value rng_randint(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  long long a = (long long)zxv_as_number(py_require_arg(args, n, 0, kw, "a"));
  long long b = (long long)zxv_as_number(py_require_arg(args, n, 1, kw, "b"));
  if (b < a) {
    py_throw("ValueError", "empty range for randint()");
  }
  return rng_randrange(self,
                       zxv_list(zxv_number((double)a), zxv_number((double)(b + 1))));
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
  return zxv_number(a + (b - a) * u);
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
    double u1 = rng_random(&r);
    while (u1 <= 1e-15) {
      u1 = rng_random(&r);
    }
    double u2 = rng_random(&r);
    double mag = sqrt(-2.0 * log(u1));
    double ang = 6.28318530717958647692 * u2;
    z = mag * cos(ang);
    r.gauss_next = mag * sin(ang);
    r.has_gauss = 1;
  }
  rng_save(self, &r);
  return zxv_number(mu + z * sigma);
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
  return zxv_number(-log(u) / lambd);
}

static zx_value rng_choice(zx_value self, zx_value args) {
  zx_value seq = py_to_array(zxv_get(args, zxv_number(0)));
  size_t len = (size_t)zxv_length(seq);
  if (len == 0) {
    py_throw("IndexError", "Cannot choose from an empty sequence");
  }
  RngState r;
  rng_load(self, &r);
  size_t idx = (size_t)rng_below(&r, len);
  if (idx >= len) {
    idx = len - 1;
  }
  rng_save(self, &r);
  return zxv_get(seq, zxv_number((double)idx));
}

static zx_value rng_choices(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value pop = py_to_array(py_require_arg(args, n, 0, kw, "population"));
  zx_value weights = py_arg(args, n, 1, kw, "weights", zxv_null());
  int k = (int)zxv_as_number(py_arg(args, n, 2, kw, "k", zxv_number(1)));
  size_t plen = (size_t)zxv_length(pop);
  if (plen == 0) {
    py_throw("IndexError", "Cannot choose from an empty population");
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
      total += zxv_as_number(zxv_get(w, zxv_number((double)i)));
      cum[i] = total;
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
    if (j >= i) {
      j = i - 1;
    }
    zx_value tmp = zxv_get(x, zxv_number((double)(i - 1)));
    zxv_set(x, zxv_number((double)(i - 1)), zxv_get(x, zxv_number((double)j)));
    zxv_set(x, zxv_number((double)j), tmp);
  }
  rng_save(self, &r);
  return zxv_null();
}

static zx_value rng_sample(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value pop = py_to_array(py_require_arg(args, n, 0, kw, "population"));
  int k = (int)zxv_as_number(py_require_arg(args, n, 1, kw, "k"));
  size_t len = (size_t)zxv_length(pop);
  if (k < 0 || (size_t)k > len) {
    py_throw("ValueError", "Sample larger than population or is negative");
  }
  zx_value pool = zxv_array();
  for (size_t i = 0; i < len; i++) {
    zxv_set(pool, zxv_number((double)i), zxv_get(pop, zxv_number((double)i)));
  }
  zx_value out = zxv_array();
  RngState r;
  rng_load(self, &r);
  for (int i = 0; i < k; i++) {
    size_t j = (size_t)rng_below(&r, len - i);
    if (j >= len - (size_t)i) {
      j = len - (size_t)i - 1;
    }
    zxv_set(out, zxv_number((double)i), zxv_get(pool, zxv_number((double)j)));
    zxv_set(pool, zxv_number((double)j),
            zxv_get(pool, zxv_number((double)(len - (size_t)i - 1))));
  }
  rng_save(self, &r);
  return out;
}

static zx_value make_random(zx_value seed_arg) {
  zx_value obj = zxv_object();
  rng_seed(obj, py_absent(seed_arg) ? zxv_array() : zxv_list(seed_arg));
  zxv_set(obj, zxv_string("seed"), zxv_bind(rng_seed, obj));
  zxv_set(obj, zxv_string("random"), zxv_bind(rng_random_fn, obj));
  zxv_set(obj, zxv_string("getrandbits"), zxv_bind(rng_getrandbits, obj));
  zxv_set(obj, zxv_string("randrange"), zxv_bind(rng_randrange, obj));
  zxv_set(obj, zxv_string("randint"), zxv_bind(rng_randint, obj));
  zxv_set(obj, zxv_string("uniform"), zxv_bind(rng_uniform, obj));
  zxv_set(obj, zxv_string("gauss"), zxv_bind(rng_gauss, obj));
  zxv_set(obj, zxv_string("normalvariate"), zxv_bind(rng_gauss, obj));
  zxv_set(obj, zxv_string("expovariate"), zxv_bind(rng_expovariate, obj));
  zxv_set(obj, zxv_string("choice"), zxv_bind(rng_choice, obj));
  zxv_set(obj, zxv_string("choices"), zxv_bind(rng_choices, obj));
  zxv_set(obj, zxv_string("shuffle"), zxv_bind(rng_shuffle, obj));
  zxv_set(obj, zxv_string("sample"), zxv_bind(rng_sample, obj));
  return obj;
}

static zx_value random_ctor(zx_value ctx, zx_value args) {
  (void)ctx;
  return make_random(zxv_length(args) > 0 ? zxv_get(args, zxv_number(0)) : zxv_null());
}

static void zx_module_init(void) {
  zx_value inst = make_random(zxv_null());
  zxv_export("Random", zxv_bind(random_ctor, zxv_undefined()), "(seed?: any) => any");
  zxv_export("seed", zxv_get(inst, zxv_string("seed")), "(a?: any) => null");
  zxv_export("random", zxv_get(inst, zxv_string("random")), "() => number");
  zxv_export("getrandbits", zxv_get(inst, zxv_string("getrandbits")),
             "(k: number) => number");
  zxv_export("randrange", zxv_get(inst, zxv_string("randrange")),
             "(start: number, stop?: number, step?: number) => number");
  zxv_export("randint", zxv_get(inst, zxv_string("randint")),
             "(a: number, b: number) => number");
  zxv_export("uniform", zxv_get(inst, zxv_string("uniform")),
             "(a: number, b: number) => number");
  zxv_export("gauss", zxv_get(inst, zxv_string("gauss")),
             "(mu?: number, sigma?: number) => number");
  zxv_export("normalvariate", zxv_get(inst, zxv_string("normalvariate")),
             "(mu?: number, sigma?: number) => number");
  zxv_export("expovariate", zxv_get(inst, zxv_string("expovariate")),
             "(lambd?: number) => number");
  zxv_export("choice", zxv_get(inst, zxv_string("choice")), "(seq: any) => any");
  zxv_export("choices", zxv_get(inst, zxv_string("choices")),
             "(population: any, weights?: any, k?: number) => any[]");
  zxv_export("shuffle", zxv_get(inst, zxv_string("shuffle")), "(x: any[]) => null");
  zxv_export("sample", zxv_get(inst, zxv_string("sample")),
             "(population: any, k: number) => any[]");
}
