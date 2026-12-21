/**
 * @spin/core/data/reader: the part of Envelope for Data that runs on a
 * reader's or an authority's device, including in a browser.
 *
 * Portable (no node: imports): build and sign read requests, open delivered
 * record keys and records, create a device encryption key, and compute what
 * an authority signs for a read limit. The key service itself
 * (DataKeyService) is in @spin/core/data and needs Node.
 */
export * from "./format.js";
export * from "../policy.js";
