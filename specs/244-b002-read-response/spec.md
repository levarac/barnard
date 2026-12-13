# Observe B002 GATT read responses in Swift

## Problem and scope

A host diagnosing a Bluetooth exchange needs to correlate a Peripheral's
local B002 response with a Central's independently reported read. Reading
the Peripheral's current rotating payload after the exchange can return
bytes from a later rotation interval.

Expose an opt-in, in-process callback in the Swift Barnard engine. A B002
payload is the full characteristic value, one format-version byte followed
by the 16-byte rotating identifier (RPID). An ENIN is the interval number
used to derive the RPID.

## Behavior

- The host assigns a handler to `BarnardEngine.onB002ReadResponse` on the
  main queue. The handler defaults to nil. Assigning nil on the main queue
  detaches it. Delivery is synchronous on the main queue, with no queue of
  pending events or replay to a later handler.
- For each B002 request, capture one generation time and use its ENIN to
  select the exact payload used to serve the request. This time describes
  payload selection for the request, including reuse within the same ENIN.
- After the Peripheral hands a successful response to CoreBluetooth,
  invoke the installed handler once. Include the full payload, its actual
  first byte as the format version, the generation time and ENIN, the read
  offset, the response value supplied to CoreBluetooth after applying the
  offset, and a separate timestamp sampled immediately after dispatch.
  This observation describes local dispatch. The Central's read result
  and over-the-air delivery are outside its scope.
- Offset zero is an initial read. A positive offset is a continuation.
  Each request independently selects the current B002 payload, as before.
  An offset equal to the payload length succeeds with an empty response
  value. A negative offset or an offset past the payload length returns
  invalid offset and produces no callback. Reads of other characteristics
  produce no callback. There is no additional retry behavior.
- In the native Swift engine, `stopAuto()` synchronously suspends Peripheral
  responses for every GATT characteristic and returns `.readNotPermitted` to
  reads received while suspended. A read already in progress when Stop occurs
  is rejected if it has not yet been handed to CoreBluetooth. Resuming service
  later does not make that stale read valid.
- `startAuto()` and explicit `startAdvertise()` resume Peripheral GATT
  responses. Suspending the service does not change the joined event or the
  configured own event-info value; `leaveEvent()` remains the separate event
  reset operation. Calling `stopAdvertise()` alone retains its existing
  advertising-only behavior.

## Compatibility and privacy

The Swift callback is additive. Stop/resume changes only whether the Swift
Peripheral accepts GATT reads; characteristic values, their layout, and the
wire protocol are unchanged. There are no schema changes. No device-unique
persistent identifier is added to the wire. The engine passes RPID bytes only
to the installed in-process callback and in the existing GATT response. This
feature adds no RPID logging, persistence, or network transfer. The event
carries no Central identifier.

## Example

A Peripheral selects a 17-byte B002 payload just before an ENIN boundary
and calls CoreBluetooth with the full value for offset zero. The boundary
passes before the call returns. The callback reports the original bytes
and generation ENIN, with a dispatch time in the next interval. If the
Central requests offset 8 after rotation, the next event reports the new
interval's payload and its 9-byte suffix. An offset of 18 produces an
invalid-offset response without a callback.
