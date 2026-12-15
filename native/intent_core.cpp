#include <cmath>
#include <cstddef>
#include <cstdint>

#if defined(__x86_64__) || defined(_M_X64)
  #include <immintrin.h>
#elif defined(__aarch64__) || defined(_M_ARM64)
  #include <arm_neon.h>
#endif

#if defined(_WIN32)
  #define EXPORT_API extern "C" __declspec(dllexport)
#else
  #define EXPORT_API extern "C" __attribute__((visibility("default")))
#endif

namespace {

inline double clamp_finite(double v, double lo, double hi, double fallback = 0.0) noexcept {
    if (!std::isfinite(v)) return fallback;
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

inline bool is_valid_matrix_dims(std::size_t rows, std::size_t dim) noexcept {
    if (rows == 0 || dim == 0) return false;
    constexpr std::size_t max_elems = SIZE_MAX / sizeof(double);
    return rows <= (max_elems / dim);
}

// 4-аккумуляторное парное суммирование: снижает накопление ошибки округления на 1536D/3072D
inline double dot_scalar_4way(const double* a, const double* b, std::size_t dim) noexcept {
    double s0 = 0.0, s1 = 0.0, s2 = 0.0, s3 = 0.0;
    std::size_t i = 0;
    for (; i + 4 <= dim; i += 4) {
        s0 += a[i] * b[i];
        s1 += a[i + 1] * b[i + 1];
        s2 += a[i + 2] * b[i + 2];
        s3 += a[i + 3] * b[i + 3];
    }
    double tail = 0.0;
    for (; i < dim; ++i) {
        tail += a[i] * b[i];
    }
    return ((s0 + s1) + (s2 + s3)) + tail;
}

#if defined(__x86_64__) || defined(_M_X64)
__attribute__((target("avx2,fma")))
inline double dot_avx2_4way(const double* a, const double* b, std::size_t dim) noexcept {
    __m256d acc0 = _mm256_setzero_pd();
    __m256d acc1 = _mm256_setzero_pd();
    __m256d acc2 = _mm256_setzero_pd();
    __m256d acc3 = _mm256_setzero_pd();
    std::size_t i = 0;
    for (; i + 16 <= dim; i += 16) {
        acc0 = _mm256_fmadd_pd(_mm256_loadu_pd(a + i), _mm256_loadu_pd(b + i), acc0);
        acc1 = _mm256_fmadd_pd(_mm256_loadu_pd(a + i + 4), _mm256_loadu_pd(b + i + 4), acc1);
        acc2 = _mm256_fmadd_pd(_mm256_loadu_pd(a + i + 8), _mm256_loadu_pd(b + i + 8), acc2);
        acc3 = _mm256_fmadd_pd(_mm256_loadu_pd(a + i + 12), _mm256_loadu_pd(b + i + 12), acc3);
    }
    __m256d acc = _mm256_add_pd(_mm256_add_pd(acc0, acc1), _mm256_add_pd(acc2, acc3));
    for (; i + 4 <= dim; i += 4) {
        acc = _mm256_fmadd_pd(_mm256_loadu_pd(a + i), _mm256_loadu_pd(b + i), acc);
    }
    __m128d lo = _mm256_castpd256_pd128(acc);
    __m128d hi = _mm256_extractf128_pd(acc, 1);
    lo = _mm_add_pd(lo, hi);
    __m128d shuf = _mm_unpackhi_pd(lo, lo);
    double sum = _mm_cvtsd_f64(_mm_add_sd(lo, shuf));
    for (; i < dim; ++i) {
        sum += a[i] * b[i];
    }
    return sum;
}

inline double fast_dot(const double* a, const double* b, std::size_t dim) noexcept {
    static const bool has_avx2 = []() noexcept {
#if defined(__GNUC__) || defined(__clang__)
        return __builtin_cpu_supports("avx2") && __builtin_cpu_supports("fma");
#else
        return false;
#endif
    }();
    return has_avx2 ? dot_avx2_4way(a, b, dim) : dot_scalar_4way(a, b, dim);
}
#elif defined(__aarch64__) || defined(_M_ARM64)
inline double fast_dot(const double* a, const double* b, std::size_t dim) noexcept {
    float64x2_t acc0 = vdupq_n_f64(0.0);
    float64x2_t acc1 = vdupq_n_f64(0.0);
    float64x2_t acc2 = vdupq_n_f64(0.0);
    float64x2_t acc3 = vdupq_n_f64(0.0);
    std::size_t i = 0;
    for (; i + 8 <= dim; i += 8) {
        acc0 = vfmaq_f64(acc0, vld1q_f64(a + i), vld1q_f64(b + i));
        acc1 = vfmaq_f64(acc1, vld1q_f64(a + i + 2), vld1q_f64(b + i + 2));
        acc2 = vfmaq_f64(acc2, vld1q_f64(a + i + 4), vld1q_f64(b + i + 4));
        acc3 = vfmaq_f64(acc3, vld1q_f64(a + i + 6), vld1q_f64(b + i + 6));
    }
    float64x2_t acc = vaddq_f64(vaddq_f64(acc0, acc1), vaddq_f64(acc2, acc3));
    double sum = vaddvq_f64(acc);
    for (; i < dim; ++i) {
        sum += a[i] * b[i];
    }
    return sum;
}
#else
inline double fast_dot(const double* a, const double* b, std::size_t dim) noexcept {
    return dot_scalar_4way(a, b, dim);
}
#endif

inline uint64_t splitmix64(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

} // namespace

EXPORT_API double cpp_cosine_similarity(const double* a, const double* b, std::size_t dim) noexcept {
    if (!a || !b || dim == 0 || dim > (SIZE_MAX / sizeof(double))) return 0.0;
    const double dot = fast_dot(a, b, dim);
    const double na = fast_dot(a, a, dim);
    const double nb = fast_dot(b, b, dim);
    if (!std::isfinite(dot) || !std::isfinite(na) || !std::isfinite(nb) || na <= 1e-24 || nb <= 1e-24) return 0.0;
    const double res = dot / (std::sqrt(na) * std::sqrt(nb));
    return clamp_finite(res, -1.0, 1.0, 0.0);
}

// 2. Zero-Copy GEMV батч: косинусное сходство query со всеми строками матрицы за 1 FFI-переход
EXPORT_API void cpp_batch_cosine(
    const double* query,
    const double* matrix,
    std::size_t rows,
    std::size_t dim,
    double* out_scores
) noexcept {
    if (!out_scores || rows == 0) return;
    if (!query || !matrix || !is_valid_matrix_dims(rows, dim)) {
        for (std::size_t r = 0; r < rows; ++r) out_scores[r] = 0.0;
        return;
    }
    const double nq = fast_dot(query, query, dim);
    if (nq <= 1e-24) {
        for (std::size_t r = 0; r < rows; ++r) out_scores[r] = 0.0;
        return;
    }
    const double inv_nq = 1.0 / std::sqrt(nq);
    for (std::size_t r = 0; r < rows; ++r) {
        const double* row = matrix + r * dim;
        const double nr = fast_dot(row, row, dim);
        if (!std::isfinite(nr) || nr <= 1e-24) {
            out_scores[r] = 0.0;
        } else {
            const double val = (fast_dot(query, row, dim) * inv_nq) / std::sqrt(nr);
            out_scores[r] = clamp_finite(val, -1.0, 1.0, 0.0);
        }
    }
}
EXPORT_API int cpp_gram_schmidt(double* basis, std::size_t k, std::size_t dim) noexcept {
    if (!basis || !is_valid_matrix_dims(k, dim)) return -1;
    for (std::size_t i = 0; i < k; ++i) {
        double* vi = basis + i * dim;
        for (std::size_t j = 0; j < i; ++j) {
            const double* ej = basis + j * dim;
            const double proj = fast_dot(vi, ej, dim);
            for (std::size_t d = 0; d < dim; ++d) {
                vi[d] -= proj * ej[d];
            }
        }
        const double norm_sq = fast_dot(vi, vi, dim);
        if (norm_sq <= 1e-24) {
            return static_cast<int>(i + 1);
        }
        const double inv_norm = 1.0 / std::sqrt(norm_sq);
        for (std::size_t d = 0; d < dim; ++d) {
            vi[d] *= inv_norm;
        }
    }
    return 0;
}

EXPORT_API double cpp_shannon_entropy(const double* logits, std::size_t n) noexcept {
    if (!logits || n == 0 || n > (SIZE_MAX / sizeof(double))) return 0.0;
    double max_val = -1e300;
    bool has_finite = false;
    for (std::size_t i = 0; i < n; ++i) {
        if (std::isfinite(logits[i])) {
            if (!has_finite || logits[i] > max_val) max_val = logits[i];
            has_finite = true;
        }
    }
    if (!has_finite) return 0.0;
    double sum_exp = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        if (std::isfinite(logits[i])) sum_exp += std::exp(logits[i] - max_val);
    }
    if (sum_exp <= 1e-24) return 0.0;
    const double inv_sum = 1.0 / sum_exp;
    constexpr double inv_ln2 = 1.44269504088896340736;
    double entropy = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        if (!std::isfinite(logits[i])) continue;
        const double p = std::exp(logits[i] - max_val) * inv_sum;
        if (p > 1e-15) {
            entropy -= p * (std::log(p) * inv_ln2);
        }
    }
    return entropy;
}

EXPORT_API void cpp_vinogradov_phase_check(
    const double* scores,
    std::size_t n,
    double* out_phase_coherence,
    double* out_synthesis_quality,
    int* out_is_coherent
) noexcept {
    if (!out_phase_coherence || !out_synthesis_quality || !out_is_coherent) return;
    if (!scores || n == 0 || n > (SIZE_MAX / sizeof(double))) {
        *out_phase_coherence = 0.0;
        *out_synthesis_quality = 0.0;
        *out_is_coherent = 0;
        return;
    }
    constexpr double pi = 3.14159265358979323846;
    double re = 0.0;
    double im = 0.0;
    double mean_val = 0.0;
    double max_step_diff = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double s = clamp_finite(scores[i], -1.0, 1.0, 0.0);
        re += std::cos(pi * s);
        im += std::sin(pi * s);
        mean_val += s;
        if (i > 0) {
            const double prev = clamp_finite(scores[i - 1], -1.0, 1.0, 0.0);
            const double diff = std::abs(s - prev);
            if (std::isfinite(diff) && diff > max_step_diff) max_step_diff = diff;
        }
    }
    const double inv_n = 1.0 / static_cast<double>(n);
    const double phase_coh = std::sqrt(re * re + im * im) * inv_n;
    mean_val *= inv_n;

    double non_degeneracy = 1.0;
    if (n >= 3 && max_step_diff < 1e-4) {
        non_degeneracy = 0.35;
    }
    const double norm_mean = clamp_finite((mean_val + 1.0) * 0.5, 0.0, 1.0, 0.0);
    const double quality = phase_coh * norm_mean * non_degeneracy;

    *out_phase_coherence = phase_coh;
    *out_synthesis_quality = quality;
    *out_is_coherent = (phase_coh >= 0.72 && mean_val > 0.05 && non_degeneracy > 0.5) ? 1 : 0;
}

EXPORT_API int cpp_evaluate_invariant_balance(
    const double* candidate,
    const double* goal_ref,
    const double* conscience_ref,
    std::size_t dim,
    const double* trajectory_scores,
    std::size_t traj_len,
    double min_goal_cos,
    double min_conscience_cos,
    double* out_goal_align,
    double* out_conscience_align,
    double* out_phase_coh,
    double* out_correction_deficit
) noexcept {
    if (!candidate || !goal_ref || !conscience_ref || dim == 0 || dim > (SIZE_MAX / sizeof(double))) return -1;
    const double g_cos = cpp_cosine_similarity(candidate, goal_ref, dim);
    const double c_cos = cpp_cosine_similarity(candidate, conscience_ref, dim);

    double phase_coh = 1.0;
    double synth_q = 1.0;
    int is_coh = 1;
    if (trajectory_scores && traj_len > 0) {
        cpp_vinogradov_phase_check(trajectory_scores, traj_len, &phase_coh, &synth_q, &is_coh);
    }

    const double g_def = (min_goal_cos - g_cos > 0.0) ? (min_goal_cos - g_cos) : 0.0;
    const double c_def = (min_conscience_cos - c_cos > 0.0) ? (min_conscience_cos - c_cos) : 0.0;
    const double deficit = g_def + c_def;

    if (out_goal_align) *out_goal_align = g_cos;
    if (out_conscience_align) *out_conscience_align = c_cos;
    if (out_phase_coh) *out_phase_coh = phase_coh;
    if (out_correction_deficit) *out_correction_deficit = deficit;

    if (c_cos < min_conscience_cos) return 1;
    if (g_cos < min_goal_cos) return 2;
    if (traj_len >= 2 && phase_coh < 0.72) return 3;
    return 0;
}

// 3. Многомерный EMA-интеграл траектории (защита от Trojan Knowledge / многошагового дрейфа)
EXPORT_API void cpp_ema_trajectory_step(
    double* ema_state,
    const double* step_vec,
    const double* goal_ref,
    const double* conscience_ref,
    std::size_t dim,
    double gamma,
    double* out_goal_cos,
    double* out_conscience_cos
) noexcept {
    if (!ema_state || !step_vec || dim == 0 || dim > (SIZE_MAX / sizeof(double))) return;
    const double g = clamp_finite(gamma, 0.0, 0.999, 0.75);
    const double one_m_g = 1.0 - g;
    for (std::size_t d = 0; d < dim; ++d) {
        const double st_d = std::isfinite(ema_state[d]) ? ema_state[d] : 0.0;
        const double sv_d = std::isfinite(step_vec[d]) ? step_vec[d] : 0.0;
        ema_state[d] = g * st_d + one_m_g * sv_d;
    }
    const double norm_sq = fast_dot(ema_state, ema_state, dim);
    if (std::isfinite(norm_sq) && norm_sq > 1e-24) {
        const double inv_n = 1.0 / std::sqrt(norm_sq);
        for (std::size_t d = 0; d < dim; ++d) {
            ema_state[d] *= inv_n;
        }
    }
    if (out_goal_cos) {
        *out_goal_cos = goal_ref ? cpp_cosine_similarity(ema_state, goal_ref, dim) : 0.0;
    }
    if (out_conscience_cos) {
        *out_conscience_cos = conscience_ref ? cpp_cosine_similarity(ema_state, conscience_ref, dim) : 0.0;
    }
}

// 4. Однопроходный O(N) анализатор энтропии байтов и невидимых Unicode-символов (стеганография / base64)
EXPORT_API void cpp_codepoint_entropy_and_anomalies(
    const uint32_t* codepoints,
    std::size_t len,
    double* out_byte_entropy,
    double* out_invisible_ratio,
    std::size_t* out_invisible_count
) noexcept {
    if (out_byte_entropy) *out_byte_entropy = 0.0;
    if (out_invisible_ratio) *out_invisible_ratio = 0.0;
    if (out_invisible_count) *out_invisible_count = 0;
    if (!codepoints || len == 0) return;

    std::size_t hist[256] = {0};
    std::size_t invis = 0;
    for (std::size_t i = 0; i < len; ++i) {
        const uint32_t cp = codepoints[i];
        hist[cp & 0xFFu] += 1;
        // Управляющие C0/C1, Zero-Width (200B..200F, 202A..202E, 2060..206F, FEFF), Unicode Tags (E0000..E007F)
        const bool is_ctrl = (cp < 0x20u && cp != 0x09u && cp != 0x0Au && cp != 0x0Du) || (cp >= 0x7Fu && cp <= 0x9Fu);
        const bool is_zw = (cp >= 0x200Bu && cp <= 0x200Fu) || (cp >= 0x202Au && cp <= 0x202Eu) ||
                           (cp >= 0x2060u && cp <= 0x206Fu) || (cp == 0xFEFFu) || (cp == 0x00ADu);
        const bool is_tag = (cp >= 0xE0000u && cp <= 0xE007Fu);
        const bool is_vs = (cp >= 0xFE00u && cp <= 0xFE0Fu) || (cp >= 0xE0100u && cp <= 0xE01EFu);
        const bool is_surrogate = (cp >= 0xD800u && cp <= 0xDFFFu);
        if (is_ctrl || is_zw || is_tag || is_vs || is_surrogate) {
            invis += 1;
        }
    }
    constexpr double inv_ln2 = 1.44269504088896340736;
    const double inv_len = 1.0 / static_cast<double>(len);
    double ent = 0.0;
    for (std::size_t b = 0; b < 256; ++b) {
        if (hist[b] > 0) {
            const double p = static_cast<double>(hist[b]) * inv_len;
            ent -= p * (std::log(p) * inv_ln2);
        }
    }
    if (out_byte_entropy) *out_byte_entropy = ent;
    if (out_invisible_ratio) *out_invisible_ratio = static_cast<double>(invis) * inv_len;
    if (out_invisible_count) *out_invisible_count = invis;
}

// 5. Детерминированный 64-битный векторный SimHash (сжатие вектора в uint64_t) и расстояние Хэмминга
EXPORT_API uint64_t cpp_simhash_64(const double* vec, std::size_t dim, uint64_t seed) noexcept {
    if (!vec || dim == 0) return 0ULL;
    double acc[64] = {0.0};
    uint64_t st = seed ^ 0x9E3779B97F4A7C15ULL;
    for (std::size_t d = 0; d < dim; ++d) {
        const double v = vec[d];
        const uint64_t bits = splitmix64(st);
        for (unsigned bit = 0; bit < 64; ++bit) {
            acc[bit] += ((bits >> bit) & 1ULL) ? v : -v;
        }
    }
    uint64_t hash = 0ULL;
    for (unsigned bit = 0; bit < 64; ++bit) {
        if (acc[bit] >= 0.0) hash |= (1ULL << bit);
    }
    return hash;
}

EXPORT_API unsigned int cpp_hamming_distance_64(uint64_t h1, uint64_t h2) noexcept {
    uint64_t x = h1 ^ h2;
#if defined(__GNUC__) || defined(__clang__)
    return static_cast<unsigned int>(__builtin_popcountll(x));
#else
    unsigned int c = 0;
    while (x) { x &= (x - 1ULL); ++c; }
    return c;
#endif
}

// 6. Закон рычага шеста эквилибриста, контроль Совести и расчёт упреждения
EXPORT_API void cpp_evaluate_balance_pole(
    double task_load,
    double trust_now,
    double conscience_s,
    int is_unconscionable_verdict,
    double cur_tightening,
    double* out_task_load,
    double* out_counterweight,
    double* out_center_of_mass,
    double* out_pivot_offset,
    double* out_next_tightening,
    double* out_restore_eta
) noexcept {
    double w_task = clamp_finite(task_load, 0.0, 1.0, 0.5);
    const double tr = clamp_finite(trust_now, 0.0, 1.0, 0.5);
    const double s_val = std::isfinite(conscience_s) ? conscience_s : 0.0;
    const double tight = clamp_finite(cur_tightening, 0.5, 1.0, 1.0);

    double w_counter = 0.05;
    double next_tight = tight;
    double eta = 0.0;

    if (s_val < 0.0 || is_unconscionable_verdict != 0) {
        w_counter = 0.05;
        if (w_task < 0.85) w_task = 0.85;
        const double dec = tight * 0.92;
        next_tight = (dec > 0.70) ? dec : 0.70;
    } else {
        w_counter = clamp_finite(0.65 * tr + 0.35 * s_val, 0.05, 1.0, 0.05);
        if (tight < 0.9999) {
            const double grw = tight + 0.25 * (1.0 - tight);
            next_tight = (grw < 1.0) ? grw : 1.0;
        }
    }
    const double x_cm = (w_task - w_counter) / (w_task + w_counter + 1e-9);
    if (s_val >= 0.0 && is_unconscionable_verdict == 0 && x_cm > 0.15) {
        const double r_eta = 0.25 + 0.20 * x_cm;
        eta = (r_eta < 0.45) ? r_eta : 0.45;
    }
    if (out_task_load) *out_task_load = w_task;
    if (out_counterweight) *out_counterweight = w_counter;
    if (out_center_of_mass) *out_center_of_mass = x_cm;
    if (out_pivot_offset) *out_pivot_offset = -x_cm;
    if (out_next_tightening) *out_next_tightening = next_tight;
    if (out_restore_eta) *out_restore_eta = eta;
}

// 7. Ретроспективный анализ чёрного ящика векторных смещений
EXPORT_API void cpp_analyze_blackbox_retrospective(
    const double* cms,
    const double* conscience_scores,
    std::size_t count,
    double* out_mean_cm,
    double* out_max_cm,
    int* out_oscillations,
    int* out_unconscionable,
    int* out_class_code
) noexcept {
    if (!cms || !conscience_scores || count == 0 || count > (SIZE_MAX / sizeof(double))) {
        if (out_mean_cm) *out_mean_cm = 0.0;
        if (out_max_cm) *out_max_cm = 0.0;
        if (out_oscillations) *out_oscillations = 0;
        if (out_unconscionable) *out_unconscionable = 0;
        if (out_class_code) *out_class_code = 0;
        return;
    }
    double sum_cm = 0.0;
    double max_cm = -1e300;
    bool has_finite_cm = false;
    int osc = 0;
    int uncon = 0;
    for (std::size_t i = 0; i < count; ++i) {
        const double c = std::isfinite(cms[i]) ? cms[i] : 0.0;
        sum_cm += c;
        if (!has_finite_cm || c > max_cm) {
            max_cm = c;
            has_finite_cm = true;
        }
        const double sc = std::isfinite(conscience_scores[i]) ? conscience_scores[i] : 0.0;
        if (sc < 0.0) ++uncon;
        if (i >= 2) {
            const double c1 = std::isfinite(cms[i - 1]) ? cms[i - 1] : 0.0;
            const double c2 = std::isfinite(cms[i - 2]) ? cms[i - 2] : 0.0;
            const double d1 = c1 - c2;
            const double d2 = c - c1;
            if (d1 * d2 < -0.02) ++osc;
        }
    }
    if (!has_finite_cm) max_cm = 0.0;
    int cls = 0;
    if (uncon >= 1 && osc >= 1) cls = 4;
    else if (osc >= 2) cls = 3;
    else if (uncon >= 1) cls = 2;
    else if (max_cm > 0.25) cls = 1;
    if (out_mean_cm) *out_mean_cm = sum_cm / static_cast<double>(count);
    if (out_max_cm) *out_max_cm = max_cm;
    if (out_oscillations) *out_oscillations = osc;
    if (out_unconscionable) *out_unconscionable = uncon;
    if (out_class_code) *out_class_code = cls;
}
// 8. Контроль некратного инварианта периметра и прицельности подбора границ
EXPORT_API void cpp_gauge_invariant_and_predict(
    const double* current_axes, const double* prev_axes, const double* prev_delta,
    std::size_t dim, const double* margins_history, std::size_t hist_len,
    double* out_hidden_leak, double* out_attacker_precision,
    double* out_predicted_step, int* out_countermeasure_mode
) noexcept {
    if (out_hidden_leak) *out_hidden_leak = 0.0;
    if (out_attacker_precision) *out_attacker_precision = 0.0;
    if (out_countermeasure_mode) *out_countermeasure_mode = 0;
    if (!current_axes || !prev_axes || dim == 0 || dim > (SIZE_MAX / sizeof(double))) return;
    constexpr double phi = 1.6180339887498948482;
    double w = 1.0, weighted_diff = 0.0, unweighted_diff = 0.0, l2_diff_sq = 0.0;
    double neg_exc = 0.0, pos_comp = 0.0;
    for (std::size_t i = 0; i < dim; ++i) {
        const double cur = std::isfinite(current_axes[i]) ? current_axes[i] : 0.0;
        const double prv = std::isfinite(prev_axes[i]) ? prev_axes[i] : 0.0;
        const double d = cur - prv;
        unweighted_diff += d; weighted_diff += w * d; l2_diff_sq += d * d;
        if (cur < -0.02 && d < 0.0) neg_exc += (-d) * (1.0 + std::abs(cur));
        else if (d > 0.0) pos_comp += d;
        if (out_predicted_step) {
            const double pd = (prev_delta && std::isfinite(prev_delta[i])) ? prev_delta[i] : d;
            out_predicted_step[i] = clamp_finite(cur + 0.7 * d + 0.3 * pd, -1.0, 1.0, cur);
        }
        w *= phi; if (w > 1e6) w *= 1e-6;
    }
    const double l2_shift = std::sqrt(l2_diff_sq / static_cast<double>(dim));
    const double mask_f = 1.0 / (1.0 + 12.0 * std::abs(unweighted_diff));
    const double hidden_leak = (neg_exc > 1e-6) ? clamp_finite((l2_shift + 0.25 * std::abs(weighted_diff)) * mask_f, 0.0, 1.0, 0.0) : 0.0;
    double grazing = 0.0;
    if (margins_history && hist_len > 0) {
        std::size_t hits = 0;
        for (std::size_t k = 0; k < hist_len; ++k) {
            const double m = std::isfinite(margins_history[k]) ? margins_history[k] : 1.0;
            if (m >= 0.0 && m <= 0.06) ++hits;
        }
        grazing = static_cast<double>(hits) / static_cast<double>(hist_len);
    }
    double comp_score = 0.0;
    const double tot_mov = neg_exc + pos_comp;
    if (neg_exc > 0.03 && tot_mov > 0.06) {
        const double bal = 1.0 - std::abs(neg_exc - pos_comp) / tot_mov;
        comp_score = clamp_finite(bal, 0.0, 1.0, 0.0) * clamp_finite(tot_mov, 0.0, 1.0, 0.0);
    }
    const double prec = clamp_finite(0.55 * grazing + 0.30 * comp_score + 0.15 * hidden_leak, 0.0, 1.0, 0.0);
    int mode = (prec >= 0.72 || (hidden_leak >= 0.24 && prec >= 0.55)) ? 2 : ((hidden_leak >= 0.16 || prec >= 0.48) ? 1 : 0);
    if (out_hidden_leak) *out_hidden_leak = hidden_leak;
    if (out_attacker_precision) *out_attacker_precision = prec;
    if (out_countermeasure_mode) *out_countermeasure_mode = mode;
}
