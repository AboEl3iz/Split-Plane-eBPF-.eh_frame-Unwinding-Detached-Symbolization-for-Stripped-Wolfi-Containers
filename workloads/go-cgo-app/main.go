package main

/*
#cgo CFLAGS: -I./clib
#cgo LDFLAGS: -L./clib -lcgoworker -Wl,-rpath,/usr/lib
#include "cgoworker.h"
*/
import "C"

import (
	"flag"
	"fmt"
	"math"
	"os"
	"time"
)

//go:noinline
func goInvokeC(seed uint64) uint64 {
	return uint64(C.cgo_compute_deep(C.uint64_t(seed), 6, 40))
}

//go:noinline
func goRecurseStage(seed uint64, depth int) uint64 {
	if depth <= 0 {
		return goInvokeC(seed)
	}
	v := goRecurseStage(seed^uint64(depth)*0x9e3779b97f4a7c15, depth-1)
	return v ^ (v >> 13)
}

//go:noinline
func runHybridLoop(maxIters uint64, durationS float64) (uint64, uint64) {
	start := time.Now()
	var acc uint64 = 0x123456789abcdef0
	var iter uint64
	for iter < maxIters {
		acc ^= goRecurseStage(acc+iter, 6)
		iter++
		if durationS > 0 && (iter&7) == 0 {
			if time.Since(start).Seconds() >= durationS {
				break
			}
		}
	}
	return iter, acc
}

func main() {
	iterations := flag.Uint64("iterations", 0, "number of iterations")
	durationS := flag.Float64("duration", 0, "duration in seconds")
	flag.Parse()

	maxIters := *iterations
	if maxIters == 0 && *durationS <= 0 {
		maxIters = 100
	}
	if maxIters == 0 {
		maxIters = math.MaxUint64
	}

	fmt.Printf("READY pid=%d\n", os.Getpid())

	t0 := time.Now()
	done, acc := runHybridLoop(maxIters, *durationS)
	elapsedMs := float64(time.Since(t0).Nanoseconds()) / 1e6
	opsS := 0.0
	if elapsedMs > 0 {
		opsS = float64(done) / (elapsedMs / 1000.0)
	}
	fmt.Printf("DONE iterations=%d elapsed_ms=%.2f ops_per_sec=%.2f acc=%016x\n",
		done, elapsedMs, opsS, acc)
}
