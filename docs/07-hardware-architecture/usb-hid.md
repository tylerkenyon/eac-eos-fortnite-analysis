# USB and Human Interface Devices

## Enumeration and input delivery

USB describes a device in layers. The device descriptor supplies whole-device properties such as vendor and product identifiers. Configuration and interface descriptors describe the functions a host can configure. Endpoint descriptors describe the channels that carry data. A single USB device can expose several interfaces. Windows derives some Plug and Play identifiers from device-supplied descriptor fields. [Microsoft, USB descriptors](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/usb-descriptors) · [Microsoft, USB device descriptor](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/usb-device-descriptors)

Human Interface Device (HID) is a device model with transports that include USB. HID report descriptors describe controls, usages and report formats. Input reports carry control state from the device. Output reports carry host-to-device state such as keyboard LEDs. Feature reports commonly carry configuration. Windows' HID class driver sits between transport drivers and HID clients. A client can be an OS input driver, a service or an application, depending on the collection and access model. [Microsoft, HID architecture](https://learn.microsoft.com/en-us/windows-hardware/drivers/hid/hid-architecture) · [Microsoft, HID concepts](https://learn.microsoft.com/en-us/windows-hardware/drivers/hid/)

```mermaid
flowchart LR
    D[HID device] -->|Reports| T[Transport driver]
    T --> H[Windows HID class driver]
    H --> C[Client of the HID collection]
```

At this boundary, a descriptor can support device or collection classification. A report establishes the state delivered at a particular observation point. A claim about how that state originated needs evidence from the observed layer and any transformations before or after it. [Microsoft, HID architecture](https://learn.microsoft.com/en-us/windows-hardware/drivers/hid/hid-architecture)

## Repository applicability

**Unknown for EAC-EOS.** The [historical hardware chapter](../04_DMA_HWID_and_Hardware_Telemetry.md) proposes input monitoring. Establishing such behavior would require build-bound evidence for an input source, consumer and resulting decision. Compare [hardware identity](hardware-identity.md) and the [evidence register](../14-evidence-register/README.md).

*Revision history · 2026-12-03 — Initial platform reference.*
