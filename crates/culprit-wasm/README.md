# culprit-wasm

A small WebAssembly bridge to Culprit’s portable plan operations.

## Purpose

Lets browser projects parse plans and deadlocks, compare plans and export a plan without database drivers or the desktop application.

## Ownership

`culprit-model` owns portable plan values, `culprit-plans` dispatches pure operations, and `culprit-portable-roster` provides the built-in codec registrations. This crate adapts those operations to the browser JSON API.

## Browser package

The typed JavaScript API and build instructions are in [`packages/culprit-wasm`](../../packages/culprit-wasm/README.md). The build measures the actual binary and compressed sizes.

Run `python3 dev/licenses.py` from the repository root before the package build. The existing generator supplies the third-party notices bundled with the module.

English is embedded by default. Enable `locales` to include the other catalogs.
