IMAGE ?= localhost/post-investigation-analysis:dev
PLATFORM ?= linux/arm64

.PHONY: test image
test:
	AWS_EC2_METADATA_DISABLED=true uv run --frozen --group test pytest -q

image:
	podman build --platform $(PLATFORM) --tag $(IMAGE) --file Containerfile .
