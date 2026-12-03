# GPU architecture

## Work submission and address spaces

The Windows Display Driver Model (WDDM) includes user-mode and kernel-mode driver components and operating-system scheduling and video-memory management. The user-mode driver submits work in command buffers. WDDM manages context scheduling and the residency of memory used by the GPU. WDDM 2.x introduced GPU virtual addressing, including per-process GPU virtual address spaces. [Microsoft, WDDM overview](https://learn.microsoft.com/en-us/windows-hardware/drivers/display/windows-vista-display-driver-model-design-guide) · [Microsoft, per-process GPU virtual address spaces](https://learn.microsoft.com/en-us/windows-hardware/drivers/display/per-process-gpu-virtual-address-spaces)

In the WDDM GpuMmu model, a GPU memory management unit translates the GPU's per-process virtual addresses using its own page tables. WDDM also documents a shared-address-space model in which an IOMMU translates accesses for a GPU using a process identifier. WDDM's system-facing IOMMU isolation and DMA remapping address what system memory a GPU can target. The supplied platform and driver capabilities govern which modes apply. [Microsoft, GpuMmu model](https://learn.microsoft.com/en-us/windows-hardware/drivers/display/gpummu-model) · [Microsoft, IOMMU model](https://learn.microsoft.com/en-us/windows-hardware/drivers/display/iommu-model) · [Microsoft, IOMMU-based GPU isolation](https://learn.microsoft.com/en-us/windows-hardware/drivers/display/iommu-based-gpu-isolation) · [Microsoft, GPU DMA remapping](https://learn.microsoft.com/en-us/windows-hardware/drivers/display/iommu-dma-remapping)

## Repository applicability

**Unknown for EAC-EOS.** Adapter enumeration, observing a display-driver interface and monitoring graphics work are distinct claims. The archived hardware chapter can supply hypotheses about the first two. Product attribution needs evidence of the graphics object or interface accessed, the owning component and relevant build. See [PCIe, DMA and the IOMMU](pcie-dma-iommu.md), [historical hardware research](../04_DMA_HWID_and_Hardware_Telemetry.md) and the [evidence register](../14-evidence-register/README.md).

*Revision history · 2026-12-03 — Initial platform reference.*
