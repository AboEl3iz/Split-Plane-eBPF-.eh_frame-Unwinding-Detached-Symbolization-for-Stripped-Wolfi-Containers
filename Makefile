.PHONY: audit build-debuginfod build-profiler build-symbolizer smoke-ebpf symbolize-smoke \
        build-workloads build-containers inspect-elf test-unwind audit-tables \
        bench-sframe bench-fp-tax bench-root report clean

audit:
	./scripts/00-env-audit.sh

build-debuginfod:
	cargo build --release -p debuginfod-srv

build-profiler:
	cargo build --release -p ebpf-profiler

build-symbolizer:
	cargo build --release -p symbolizer

smoke-ebpf: build-profiler
	sudo ./scripts/03-smoke-ebpf.sh

symbolize-smoke: build-debuginfod build-symbolizer
	./scripts/04-symbolize-smoke.sh

bench-sframe:
	./scripts/05-bench-sframe.sh

bench-fp-tax:
	./scripts/05-bench-fp-tax.sh

bench-root: build-debuginfod build-profiler build-symbolizer
	sudo ./scripts/05-run-root-benchmarks.sh

report:
	python3 ./scripts/06-generate-report.py

build-workloads:
	BUILD_DOCKER=0 ./scripts/02-build-containers.sh

build-containers:
	BUILD_DOCKER=1 ./scripts/02-build-containers.sh

inspect-elf: build-debuginfod
	./scripts/01-inspect-elf.sh

test-unwind:
	cargo test --workspace

audit-tables:
	cargo run --release -p unwind-table --bin audit-tables -- \
		results/staging/c-o2-stripped/app \
		results/staging/c-o2-fp-stripped/app \
		results/staging/c-o2-no-eh-stripped/app \
		results/staging/rust-rel-stripped/app \
		results/staging/rust-rel-fp-stripped/app \
		results/staging/rust-rel-no-eh-stripped/app \
		results/staging/go-stripped/app \
		results/staging/go-split-debug/app

clean:
	rm -rf results/staging results/build-manifest.tsv symbol-store target
