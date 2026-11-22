// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package testsupport

import "errors"

// DefaultSeed and DefaultTime are those of the C test driver's encrypt-cryptainer subcommand: seed 1, and the clock
// at 2026-01-01T00:00:00Z in units of 1/10000 second.
const (
	DefaultSeed uint64 = 1
	DefaultTime uint64 = 17672256000000
)

// NoFailure is the FailAtCallIndex of hooks that never fail.
const NoFailure = -1

// ErrInjectedRandomFailure is returned by DeterministicHooks.FillRandom at FailAtCallIndex.
var ErrInjectedRandomFailure = errors.New("injected random failure")

// ErrReplayedRandomExhausted is returned by ReplayedRandomHooks.FillRandom when the replayed bytes run out.
var ErrReplayedRandomExhausted = errors.New("replayed randomness exhausted")

// SplitMix64Next advances a splitmix64 state and returns its next output, as wa_splitmix64_next of the C test
// support.
func SplitMix64Next(state *uint64) uint64 {
	*state += 0x9e3779b97f4a7c15
	value := *state
	value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9
	value = (value ^ (value >> 27)) * 0x94d049bb133111eb
	return value ^ (value >> 31)
}

// DeterministicHooks are the deterministic platform hooks of the C test driver: random bytes from a splitmix64
// generator (one output per 8 bytes, little-endian, the rest of the last output dropped), and a clock starting at
// a given time and incremented by a step at each call.
type DeterministicHooks struct {
	state uint64
	// CallCount counts FillRandom calls, failed ones included, as the C driver's random_call_count.
	CallCount int
	// ProducedByteCount counts the random bytes produced.
	ProducedByteCount int
	// FailAtCallIndex is the 0-based index of the FillRandom call that fails, or NoFailure.
	FailAtCallIndex int
	// FailureWasInjected tells whether the failure happened.
	FailureWasInjected bool
	// RecordedLengths are the lengths of every FillRandom call, in order.
	RecordedLengths []int
	// RecordedOutputs are copies of every random output, when RecordOutputs is set.
	RecordedOutputs [][]byte
	// RecordOutputs makes FillRandom keep copies of its outputs in RecordedOutputs.
	RecordOutputs bool

	// ClockAvailable tells whether the clock exists; Time is its next value, Increment its step per call.
	ClockAvailable bool
	Time           uint64
	Increment      uint64
	ClockCallCount int
}

// NewDeterministicHooks returns the hooks of the C test driver for a seed and a start time: a clock incremented by
// 1 per call.
func NewDeterministicHooks(seed, time uint64) *DeterministicHooks {
	return &DeterministicHooks{
		state:           seed,
		FailAtCallIndex: NoFailure,
		ClockAvailable:  true,
		Time:            time,
		Increment:       1,
	}
}

// FillRandom fills p from the splitmix64 generator, or fails at FailAtCallIndex.
func (hooks *DeterministicHooks) FillRandom(p []byte) error {
	callIndex := hooks.CallCount
	hooks.CallCount++
	hooks.RecordedLengths = append(hooks.RecordedLengths, len(p))
	if callIndex == hooks.FailAtCallIndex {
		hooks.FailureWasInjected = true
		return ErrInjectedRandomFailure
	}
	for index := 0; index < len(p); index += 8 {
		value := SplitMix64Next(&hooks.state)
		for byteIndex := 0; byteIndex < 8 && index+byteIndex < len(p); byteIndex++ {
			p[index+byteIndex] = byte(value >> (8 * byteIndex))
		}
	}
	hooks.ProducedByteCount += len(p)
	if hooks.RecordOutputs {
		hooks.RecordedOutputs = append(hooks.RecordedOutputs, append([]byte(nil), p...))
	}
	return nil
}

// UnixTimeInTenThousandthsOfSecond returns the clock and advances it by its step.
func (hooks *DeterministicHooks) UnixTimeInTenThousandthsOfSecond() (uint64, bool) {
	hooks.ClockCallCount++
	if !hooks.ClockAvailable {
		return 0, false
	}
	value := hooks.Time
	hooks.Time += hooks.Increment
	return value, true
}

// ReplayedRandomHooks replay given bytes as randomness, and fail once they are exhausted (the offset is then not
// advanced), as the C driver's replayed random; the clock is the default time, fixed.
type ReplayedRandomHooks struct {
	bytes []byte
	// Offset counts the bytes consumed so far.
	Offset int
	// CallCount counts FillRandom calls, failed ones included.
	CallCount int
}

// NewReplayedRandomHooks returns hooks replaying bytes.
func NewReplayedRandomHooks(bytes []byte) *ReplayedRandomHooks {
	return &ReplayedRandomHooks{bytes: bytes}
}

// FillRandom copies the next len(p) replayed bytes into p.
func (hooks *ReplayedRandomHooks) FillRandom(p []byte) error {
	hooks.CallCount++
	if len(p) > len(hooks.bytes)-hooks.Offset {
		return ErrReplayedRandomExhausted
	}
	copy(p, hooks.bytes[hooks.Offset:])
	hooks.Offset += len(p)
	return nil
}

// Exhausted tells whether every replayed byte was consumed.
func (hooks *ReplayedRandomHooks) Exhausted() bool {
	return hooks.Offset == len(hooks.bytes)
}

// UnixTimeInTenThousandthsOfSecond returns DefaultTime.
func (hooks *ReplayedRandomHooks) UnixTimeInTenThousandthsOfSecond() (uint64, bool) {
	return DefaultTime, true
}
