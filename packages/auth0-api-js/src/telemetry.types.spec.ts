import { expect, expectTypeOf, test } from 'vitest';
import type { ApiClientOptions, TelemetryConfig, TelemetryData } from './index.js';

// T-11: the shape of the public option. `npm run typecheck` compiles this file, so a
// `@ts-expect-error` that stops erroring fails the gate.
test('telemetry option types', () => {
  const defaults: ApiClientOptions['telemetry'] = undefined;
  const disabled: ApiClientOptions['telemetry'] = { enabled: false };
  const wrapper: ApiClientOptions['telemetry'] = { name: '@auth0/ai-mcp', version: '1.0.0' };
  const explicit: ApiClientOptions['telemetry'] = { enabled: true, name: '@auth0/ai-mcp', version: '1.0.0' };

  // @ts-expect-error enabled: false takes no identity
  const disabledWithName: ApiClientOptions['telemetry'] = { enabled: false, name: 'a' };
  // @ts-expect-error enabled: true needs a name and a version
  const enabledAlone: ApiClientOptions['telemetry'] = { enabled: true };
  // @ts-expect-error a version is required with a name
  const nameOnly: ApiClientOptions['telemetry'] = { name: 'a' };

  expectTypeOf<ApiClientOptions['telemetry']>().toEqualTypeOf<TelemetryConfig | undefined>();
  expectTypeOf<TelemetryData>().toEqualTypeOf<{ name: string; version: string }>();

  expect([defaults, disabled, wrapper, explicit, disabledWithName, enabledAlone, nameOnly]).toHaveLength(7);
});
