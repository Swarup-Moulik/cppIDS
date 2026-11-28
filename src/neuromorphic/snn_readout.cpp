#include "snn_readout.h"
#include "robin_hood.h"
#include <algorithm>
#include <cmath>
#include <fstream>
#include <iostream>

static bool g_readout_enabled = false;
static bool g_readout_training = false;

static std::array<float, READOUT_INPUTS> g_readout_weights{};

// Scale readout dynamics inversely with N while preserving fixed threshold=80.0
// (keeps external FFI ipsp_magnitude=500.0 calibrated across all reservoir
// sizes)
static constexpr float READOUT_SCALE =
    8.0f / static_cast<float>(READOUT_INPUTS);
static constexpr float READOUT_THRESHOLD = 80.0f;
static constexpr float READOUT_TAU = 5.0f;
static constexpr float INIT_WEIGHT = 40.0f * READOUT_SCALE;
static constexpr float W_MIN = 5.0f * READOUT_SCALE;
static constexpr float W_MAX =
    (200.0f * READOUT_SCALE > 40.0f) ? (200.0f * READOUT_SCALE) : 40.0f;

static constexpr float LR_POS = 0.02f * READOUT_SCALE;
static constexpr float LR_NEG = 0.0005f * READOUT_SCALE;

static robin_hood::unordered_flat_map<uint64_t, SpikingReadoutState>
    readout_states;

void snn_readout_init() {
  readout_states.clear();
  g_readout_weights.fill(INIT_WEIGHT);
}

void snn_readout_set_mode(bool enabled, bool is_training) {
  g_readout_enabled = enabled;
  g_readout_training = is_training;
}

bool snn_readout_is_enabled() { return g_readout_enabled; }

static inline void decay_readout_state(SpikingReadoutState &state,
                                       uint64_t pkt_time_us) {
  if (state.last_update_us == 0) {
    state.last_update_us = pkt_time_us;
    return;
  }
  float dt = (pkt_time_us >= state.last_update_us)
                 ? (pkt_time_us - state.last_update_us) / 1000000.0f
                 : 0.0f;
  state.last_update_us = pkt_time_us;
  if (dt > 0.0f) {
    state.membrane_potential *= std::exp(-dt / READOUT_TAU);
  }
}

void snn_readout_integrate_spike(uint64_t flow_hash, uint32_t hidden_neuron_id,
                                 uint64_t pkt_time_us) {
  if (!g_readout_enabled || hidden_neuron_id >= READOUT_INPUTS)
    return;

  SpikingReadoutState &state = readout_states[flow_hash];
  decay_readout_state(state, pkt_time_us);

  state.membrane_potential += g_readout_weights[hidden_neuron_id];
  state.eligibility_traces[hidden_neuron_id] =
      std::min(state.eligibility_traces[hidden_neuron_id] + 1.0f, 10.0f);

  if (state.membrane_potential >= READOUT_THRESHOLD) {
    state.has_fired = true;
    state.membrane_potential = 0.0f;
  }
}

void snn_readout_inject_inhibition(uint64_t flow_hash, float ipsp_magnitude,
                                   uint64_t pkt_time_us) {
  if (!g_readout_enabled)
    return;

  auto it = readout_states.find(flow_hash);
  if (it == readout_states.end())
    return;

  decay_readout_state(it->second, pkt_time_us);
  it->second.membrane_potential =
      std::max(0.0f, it->second.membrane_potential - ipsp_magnitude);
  it->second.has_fired = false;
}

bool snn_readout_has_fired(uint64_t flow_hash) {
  auto it = readout_states.find(flow_hash);
  return (it != readout_states.end()) && it->second.has_fired;
}

void snn_readout_delete_state(uint64_t flow_hash) {
  readout_states.erase(flow_hash);
}

void snn_readout_apply_r_stdp(uint64_t flow_hash, bool is_actually_malicious,
                              bool is_suppressed_context) {
  if (!g_readout_training)
    return;

  auto it = readout_states.find(flow_hash);
  if (it == readout_states.end())
    return;

  SpikingReadoutState &state = it->second;

  float step = 0.0f;
  if (is_actually_malicious && !state.has_fired) {
    step = +LR_POS;
  } else if (!is_actually_malicious && state.has_fired) {
    if (!is_suppressed_context) {
      step = -LR_NEG;
    }
  }

  if (std::abs(step) > 1e-7f) {
    for (size_t i = 0; i < READOUT_INPUTS; ++i) {
      if (state.eligibility_traces[i] >= 1.0f) {
        g_readout_weights[i] += step * state.eligibility_traces[i];
        g_readout_weights[i] = std::clamp(g_readout_weights[i], W_MIN, W_MAX);
      }
    }
  }
}

static void print_readout_summary(const char *tag) {
  float w_min = g_readout_weights[0];
  float w_max = g_readout_weights[0];
  float sum = 0.0f;
  for (float w : g_readout_weights) {
    w_min = std::min(w_min, w);
    w_max = std::max(w_max, w);
    sum += w;
  }
  std::cout << "\n[" << tag << "] N=" << READOUT_INPUTS << " | min=" << w_min
            << " | mean=" << (sum / static_cast<float>(READOUT_INPUTS))
            << " | max=" << w_max << "\n";
  for (size_t i = 0; i < READOUT_INPUTS; ++i) {
    if (i % 8 == 0)
      std::cout << "  [" << i << "]: ";
    std::cout << g_readout_weights[i]
              << ((i + 1) % 8 == 0 || i + 1 == READOUT_INPUTS ? "\n" : ", ");
  }
}

bool snn_readout_export_model(const std::string &filepath) {
  std::ofstream out(filepath, std::ios::binary);
  if (!out)
    return false;

  out.write(reinterpret_cast<const char *>(g_readout_weights.data()),
            static_cast<std::streamsize>(sizeof(float) * READOUT_INPUTS));

  print_readout_summary("SNN READOUT EXPORT");
  return out.good();
}

bool snn_readout_load_model(const std::string &filepath) {
  std::ifstream in(filepath, std::ios::binary | std::ios::ate);
  if (!in) {
    std::cerr << "[SNN READOUT LOAD] Error: Could not open " << filepath
              << "\n";
    return false;
  }

  const std::streamsize expected_bytes =
      static_cast<std::streamsize>(sizeof(float) * READOUT_INPUTS);
  const std::streamsize file_size = in.tellg();
  if (file_size != expected_bytes) {
    std::cerr << "[SNN READOUT LOAD] Error: Size mismatch for " << filepath
              << " (expected " << expected_bytes
              << " bytes for N=" << READOUT_INPUTS << ", got " << file_size
              << " bytes). Retrain readout for this reservoir size.\n";
    return false;
  }

  in.seekg(0, std::ios::beg);
  in.read(reinterpret_cast<char *>(g_readout_weights.data()), expected_bytes);

  print_readout_summary("SNN READOUT LOAD");
  return in.good();
}
