# Top-level convenience Makefile for the masterclass.
.PHONY: all deps c cpp go rust node test diagrams pdf clean

all: c cpp go rust ## Build all compiled tools

deps: ## Check the toolchain
	./scripts/check_dependencies.sh

c: ## Build C tools
	$(MAKE) -C src/c

cpp: ## Build C++23 tools
	$(MAKE) -C src/cpp23

go: ## Build Go tools
	cd src/golang && go build ./...

rust: ## Build Rust tools
	cd src/rust && cargo build --release

node: ## Install Node deps (none required; stdlib only)
	@echo "Node tools use only the standard library."

test: ## Run smoke tests
	./tests/run_tests.sh

diagrams: ## Render Graphviz diagrams to PNG
	./scripts/render_diagrams.sh

pdf: ## Build the course PDF
	python3 scripts/build_pdf.py --output output/firewall-masterclass.pdf

clean: ## Remove build artifacts
	-$(MAKE) -C src/c clean
	-$(MAKE) -C src/cpp23 clean
	-rm -rf src/golang/bin src/rust/target
	-rm -f output/*.pdf
	-find . -name '__pycache__' -type d -prune -exec rm -rf {} +

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-10s %s\n",$$1,$$2}'
