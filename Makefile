.PHONY: help build test parity unit vectors recheck clean

JAVAC ?= javac
JAVA ?= java
SRC_DIR := src/main/java
TEST_DIR := src/test/java
BUILD := build/classes
AEGIS_SRC ?= ../aegis/src

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

build: ## Compile the Java port and the test harness with javac
	@mkdir -p $(BUILD)
	@find $(SRC_DIR) $(TEST_DIR) -name '*.java' > build/sources.txt
	$(JAVAC) -d $(BUILD) @build/sources.txt
	@echo "  compiled to $(BUILD)"

test: build parity unit ## Build then run the full parity + unit suite

parity: build ## Run the shared-vector parity suite against the Java port
	$(JAVA) -cp $(BUILD) heliosnet.aegis.ParityTests fixtures/vectors.json

unit: build ## Run the standalone unit suite (JSON, hex, Ed25519)
	$(JAVA) -cp $(BUILD) heliosnet.aegis.UnitTests

vectors: ## Regenerate fixtures/vectors.json from the original aegis sibling
	python3 tools/dump_vectors.py --aegis-src $(AEGIS_SRC) > fixtures/vectors.json
	@echo "  wrote fixtures/vectors.json"

recheck: ## Re-verify the committed fixtures against the original aegis sibling
	python3 tools/recheck_vectors.py --aegis-src $(AEGIS_SRC)

clean: ## Remove build artifacts
	rm -rf build
