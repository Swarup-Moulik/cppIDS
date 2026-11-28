#include "snn_core.h"
#include "../core/telemetry.h"
#include "robin_hood.h"
#include "snn_readout.h"
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <random>

static_assert(NUM_HIDDEN_NEURONS > 0, "NUM_HIDDEN_NEURONS must be positive.");
static_assert(NUM_HIDDEN_NEURONS == static_cast<int>(READOUT_INPUTS),
              "Core reservoir size and readout input size must match.");

// Plasticity boundaries
constexpr float W_MIN = 0.1f;
constexpr float W_MAX = 5.0f;
constexpr float POTENTIATION_FACTOR = 1.05f;
constexpr float DEPRESSION_FACTOR = 0.95f;

// Reservoir dynamic thresholds and decay constants
static float g_tau = 0.5f;
static float g_fire_threshold = 5000.0f;
static int g_debug_mode = 0;

// Precomputed per-neuron timescale bank and deterministic initial weight
// template
static std::array<float, NUM_HIDDEN_NEURONS> g_neuron_tau{};
static std::array<float, NUM_HIDDEN_NEURONS> g_inv_neuron_tau{};
static std::array<float, NUM_CHANNELS * NUM_HIDDEN_NEURONS> g_init_template{};
static bool g_tau_initialized = false;
static bool g_template_initialized = false;

// Global telemetry accumulators
static uint64_t g_total_spikes = 0;
static uint64_t g_total_synops = 0;
static uint64_t g_total_weights = 0;
static uint64_t g_total_firing_neurons = 0;
static float g_max_potential = 0.0f;
static uint32_t g_firing_neurons_window = 0;

// Weight initialization RNG
static std::mt19937 g_weight_rng{2463534242u};
#if !SNN_HETEROGENEOUS_RESERVOIR
static std::uniform_real_distribution<float> g_weight_dist(0.5f, 2.5f);
#endif

// Model adaptation and transfer baseline states
static bool g_enable_stdp = true;
static bool g_use_baseline = false;
static std::array<float, NUM_CHANNELS * NUM_HIDDEN_NEURONS>
    global_baseline_weights = {0.0f};

// Stratified synaptic weight arrays tracking verified true positives
static std::array<double, NUM_CHANNELS * NUM_HIDDEN_NEURONS>
    g_accumulated_weights[5];
static uint64_t g_accumulated_count[5] = {0};

struct SNNState {
  uint64_t last_spike_time_us = 0;
  uint64_t last_update_time_us = 0;
  float homeostatic_penalty = 0.0f;
  std::array<float, NUM_HIDDEN_NEURONS> membrane_potentials{};
  std::array<float, NUM_CHANNELS * NUM_HIDDEN_NEURONS> synaptic_weights{};
};

static robin_hood::unordered_flat_map<uint64_t, SNNState> active_snn_states;
static anomaly_callback_t g_anomaly_cb = nullptr;

/* @brief Builds log-spaced (Phase B) or uniform (Phase A) per-neuron time
 * constants */
static void build_timescale_bank() {
#if SNN_HETEROGENEOUS_RESERVOIR
  if constexpr (NUM_HIDDEN_NEURONS == 1) {
    g_neuron_tau[0] = g_tau;
    g_inv_neuron_tau[0] = 1.0f / g_tau;
  } else {
    const float tau_min = std::max(0.01f, g_tau * 0.05f);
    const float tau_max = g_tau * 4.0f;
    const float ratio = tau_max / tau_min;
    for (int i = 0; i < NUM_HIDDEN_NEURONS; ++i) {
      float frac =
          static_cast<float>(i) / static_cast<float>(NUM_HIDDEN_NEURONS - 1);
      g_neuron_tau[i] = tau_min * std::pow(ratio, frac);
      g_inv_neuron_tau[i] = 1.0f / g_neuron_tau[i];
    }
  }
#else
  g_neuron_tau.fill(g_tau);
  g_inv_neuron_tau.fill(1.0f / g_tau);
#endif
  g_tau_initialized = true;
}

/* @brief Builds deterministic channel-specialized initial weight template
 * (Phase B) */
static void build_init_template() {
#if SNN_HETEROGENEOUS_RESERVOIR
  std::uniform_real_distribution<float> pref_dist(1.8f, 2.5f);
  std::uniform_real_distribution<float> base_dist(0.6f, 1.4f);
  for (int i = 0; i < NUM_HIDDEN_NEURONS; ++i) {
    int pref_channel = i % NUM_CHANNELS;
    for (int c = 0; c < NUM_CHANNELS; ++c) {
      int idx = c * NUM_HIDDEN_NEURONS + i;
      g_init_template[idx] = (c == pref_channel) ? pref_dist(g_weight_rng)
                                                 : base_dist(g_weight_rng);
    }
  }
#endif
  g_template_initialized = true;
}

void snn_seed_rng(uint32_t seed) {
  g_weight_rng.seed(seed == 0 ? 2463534242u : seed);
  build_init_template();
}

void snn_register_callback(anomaly_callback_t cb) { g_anomaly_cb = cb; }

void snn_set_mode(bool stdp_on, bool baseline_on) {
  g_enable_stdp = stdp_on;
  g_use_baseline = baseline_on;
}

void snn_accumulate_truth(uint64_t flow_hash, uint8_t reason) {
  if (reason > 4)
    reason = 0;
  auto it = active_snn_states.find(flow_hash);
  if (it != active_snn_states.end()) {
    for (size_t i = 0;
         i < static_cast<size_t>(NUM_CHANNELS * NUM_HIDDEN_NEURONS); ++i) {
      g_accumulated_weights[reason][i] += it->second.synaptic_weights[i];
    }
    g_accumulated_count[reason]++;
  }
}

bool snn_export_model(const std::string &filepath) {
  std::array<float, NUM_CHANNELS * NUM_HIDDEN_NEURONS> final_weights{};
  int valid_strata = 0;

  std::cout << "\n[SNN EXPORT] Inspecting Stratified Weights (N="
            << NUM_HIDDEN_NEURONS << "):\n";

  for (int r = 0; r < 5; ++r) {
    if (g_accumulated_count[r] > 0) {
      valid_strata++;
      for (size_t i = 0; i < final_weights.size(); ++i) {
        final_weights[i] += static_cast<float>(g_accumulated_weights[r][i] /
                                               g_accumulated_count[r]);
      }
    }
  }

  if (valid_strata == 0) {
    std::cerr << "[SNN EXPORT] Error: No valid True Positive states found.\n";
    return false;
  }

  std::cout << "[SNN EXPORT] Averaged synaptic weights per channel:\n";
  for (int c = 0; c < NUM_CHANNELS; ++c) {
    float sum = 0.0f;
    float w_min_c = W_MAX;
    float w_max_c = W_MIN;
    for (int i = 0; i < NUM_HIDDEN_NEURONS; ++i) {
      float &w = final_weights[c * NUM_HIDDEN_NEURONS + i];
      w /= static_cast<float>(valid_strata);
      sum += w;
      w_min_c = std::min(w_min_c, w);
      w_max_c = std::max(w_max_c, w);
    }
    std::cout << "  Channel " << c << " Avg: " << (sum / NUM_HIDDEN_NEURONS)
              << " (min=" << w_min_c << ", max=" << w_max_c << ")\n";
  }

  std::ofstream out(filepath, std::ios::binary);
  if (!out)
    return false;
  out.write(reinterpret_cast<const char *>(final_weights.data()),
            static_cast<std::streamsize>(final_weights.size() * sizeof(float)));
  return out.good();
}

bool snn_load_model(const std::string &filepath) {
  std::ifstream in(filepath, std::ios::binary | std::ios::ate);
  if (!in) {
    std::cerr << "[SNN LOAD] Error: Could not open model file " << filepath
              << "\n";
    return false;
  }

  const std::streamsize expected_bytes = static_cast<std::streamsize>(
      global_baseline_weights.size() * sizeof(float));
  const std::streamsize file_size = in.tellg();
  if (file_size != expected_bytes) {
    std::cerr << "[SNN LOAD] Error: Size mismatch for " << filepath
              << " (expected " << expected_bytes
              << " bytes for N=" << NUM_HIDDEN_NEURONS << ", got " << file_size
              << " bytes). Retrain model for this reservoir size.\n";
    return false;
  }

  in.seekg(0, std::ios::beg);
  in.read(reinterpret_cast<char *>(global_baseline_weights.data()),
          expected_bytes);
  return in.good();
}

void snn_configure(float tau, float threshold, int debug_mode) {
  g_tau = (tau <= 0.0001f) ? 0.001f : tau;
  g_fire_threshold = threshold;
  g_debug_mode = debug_mode;

  build_timescale_bank();
  if (!g_template_initialized) {
    build_init_template();
  }

  // Consistent 65K initial reservation keeps RAM monotonic across N=8..128
  // without pre-allocating ~1.8 GB of empty slots at N=128
  if (active_snn_states.empty()) {
    active_snn_states.reserve(65536);
  }
}

void snn_sweep_stale(float max_idle_seconds, uint64_t pkt_time_us) {
  uint64_t max_idle_us = static_cast<uint64_t>(max_idle_seconds * 1000000.0f);
  uint32_t expired_count = 0;

  for (auto it = active_snn_states.begin(); it != active_snn_states.end();) {
    if (it->second.last_spike_time_us > 0 &&
        pkt_time_us >= it->second.last_spike_time_us &&
        (pkt_time_us - it->second.last_spike_time_us) > max_idle_us) {
      it = active_snn_states.erase(it);
      expired_count++;
    } else {
      ++it;
    }
  }

  if (expired_count > 0 && g_debug_mode > 0) {
    printf("[SNN GC] Swept %u stale flows.\n", expired_count);
  }
}

void snn_reset_state() {
  active_snn_states.clear();
  g_total_spikes = g_total_synops = g_total_weights = 0;
  g_total_firing_neurons = 0;
  g_max_potential = 0.0f;
  g_firing_neurons_window = 0;
  for (int i = 0; i < 5; ++i) {
    g_accumulated_weights[i].fill(0.0);
    g_accumulated_count[i] = 0;
  }
}

void snn_receive_spike(uint64_t flow_hash, uint32_t channel_id,
                       uint32_t potential, uint64_t pkt_time_us) {
  if (!g_tau_initialized) {
    build_timescale_bank();
  }
  if (!g_template_initialized) {
    build_init_template();
  }

  g_total_spikes++;
  g_total_synops += NUM_HIDDEN_NEURONS;

  SNNState &state = active_snn_states[flow_hash];

  // Initialize new reservoir on first observation of this flow
  if (state.last_spike_time_us == 0) {
    state.last_spike_time_us = pkt_time_us;
    state.last_update_time_us = pkt_time_us;
    state.homeostatic_penalty = 0.0f;
    state.membrane_potentials.fill(0.0f);
    if (g_use_baseline) {
      state.synaptic_weights = global_baseline_weights;
    } else {
#if SNN_HETEROGENEOUS_RESERVOIR
      state.synaptic_weights = g_init_template;
#else
      for (int i = 0; i < NUM_CHANNELS * NUM_HIDDEN_NEURONS; ++i) {
        state.synaptic_weights[i] = g_weight_dist(g_weight_rng);
      }
#endif
    }
  }

  // Exponential membrane potential decay (skip exp calls on zero-dt bursts)
  float dt_spike = (pkt_time_us >= state.last_spike_time_us)
                       ? (pkt_time_us - state.last_spike_time_us) / 1000000.0f
                       : 0.0f;
  state.last_spike_time_us = pkt_time_us;

  if (dt_spike > 0.0f) {
#if SNN_HETEROGENEOUS_RESERVOIR
    for (int i = 0; i < NUM_HIDDEN_NEURONS; ++i) {
      state.membrane_potentials[i] *= std::exp(-dt_spike * g_inv_neuron_tau[i]);
    }
#else
    float decay_multiplier = std::exp(-dt_spike / g_tau);
    for (int i = 0; i < NUM_HIDDEN_NEURONS; ++i) {
      state.membrane_potentials[i] *= decay_multiplier;
    }
#endif
  }

  // Decay homeostatic refractory threshold penalty over 60 seconds
  float dt_update = (pkt_time_us >= state.last_update_time_us)
                        ? (pkt_time_us - state.last_update_time_us) / 1000000.0f
                        : 0.0f;
  state.last_update_time_us = pkt_time_us;

  if (state.homeostatic_penalty > 0.0f && dt_update > 0.0f) {
    state.homeostatic_penalty *= std::exp(-dt_update / 60.0f);
  }

  // Integrate incoming synaptic charge into hidden neurons
  const int weight_offset = static_cast<int>(channel_id) * NUM_HIDDEN_NEURONS;
  const float pot_f = static_cast<float>(potential);
  for (int i = 0; i < NUM_HIDDEN_NEURONS; ++i) {
    state.membrane_potentials[i] +=
        pot_f * state.synaptic_weights[weight_offset + i];
    if (state.membrane_potentials[i] > g_max_potential) {
      g_max_potential = state.membrane_potentials[i];
    }
  }

  // Evaluate dynamic threshold across reservoir
  const float penalty_snapshot = state.homeostatic_penalty;
  const float dynamic_threshold = g_fire_threshold + penalty_snapshot;
  constexpr float HOMEO_STEP =
      500.0f * (8.0f / static_cast<float>(NUM_HIDDEN_NEURONS));

  bool any_fired = false;
  float max_effective_potential = 0.0f;

  for (int i = 0; i < NUM_HIDDEN_NEURONS; ++i) {
    if (state.membrane_potentials[i] >= dynamic_threshold) {
      any_fired = true;
      g_firing_neurons_window++;
      g_total_firing_neurons++;
      snn_readout_integrate_spike(flow_hash, static_cast<uint32_t>(i),
                                  pkt_time_us);

      if (g_enable_stdp) {
        g_total_weights += NUM_CHANNELS;
        state.synaptic_weights[weight_offset + i] = std::min(
            state.synaptic_weights[weight_offset + i] * POTENTIATION_FACTOR,
            W_MAX);

        for (int c = 0; c < NUM_CHANNELS; ++c) {
          if (c != static_cast<int>(channel_id)) {
            int syn_idx = c * NUM_HIDDEN_NEURONS + i;
            state.synaptic_weights[syn_idx] = std::max(
                state.synaptic_weights[syn_idx] * DEPRESSION_FACTOR, W_MIN);
          }
        }
      }

      float eff =
          std::max(0.0f, state.membrane_potentials[i] - penalty_snapshot);
      if (eff > max_effective_potential) {
        max_effective_potential = eff;
      }

      state.membrane_potentials[i] = 0.0f;
      state.homeostatic_penalty =
          std::min(state.homeostatic_penalty + HOMEO_STEP, 25000.0f);
    }
  }

  // Notify scoring listener once per packet after all hidden spikes are
  // integrated
  if (any_fired && g_anomaly_cb) {
    g_anomaly_cb(flow_hash, channel_id,
                 static_cast<uint32_t>(max_effective_potential), pkt_time_us);
  }
}

void snn_apply_homeostasis(uint64_t flow_hash, float increment,
                           float max_penalty) {
  auto it = active_snn_states.find(flow_hash);
  if (it != active_snn_states.end() && it->second.last_spike_time_us > 0) {
    it->second.homeostatic_penalty =
        std::min(it->second.homeostatic_penalty + increment, max_penalty);
  }
}

void snn_get_telemetry_flat(uint64_t *out_spikes, uint64_t *out_synops,
                            uint64_t *out_weights, uint32_t *out_neurons) {
  *out_spikes = g_total_spikes;
  *out_synops = g_total_synops;
  *out_weights = g_total_weights;
  *out_neurons = static_cast<uint32_t>(g_total_firing_neurons);
  g_firing_neurons_window = 0;
}

float snn_get_max_potential() { return g_max_potential; }

void snn_delete_state(uint64_t flow_hash) {
  active_snn_states.erase(flow_hash);
  snn_readout_delete_state(flow_hash);
}
