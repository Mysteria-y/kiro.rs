import { expect, test } from 'bun:test'
import { canManuallyBindStaticIp, eligibleForStaticIp } from '../src/lib/static-ip-provider'
test('personal provider policy uses provider rather than subscription level', () => {
  expect(eligibleForStaticIp({authMethod:'social',provider:'Github'}, ['github'])).toBe(true)
  expect(eligibleForStaticIp({authMethod:'social',provider:'Google'}, ['github'])).toBe(false)
  expect(eligibleForStaticIp({authMethod:'idc',provider:'BuilderID'}, ['builderid'])).toBe(true)
})
test('enterprise and ambiguous identities cannot enter personal bindings', () => {
  for (const c of [{authMethod:'idc',provider:'Enterprise'}, {authMethod:'external_idp',provider:'Google'}, {authMethod:'api_key',provider:'Github'}, {authMethod:'social',provider:null}]) {
    expect(eligibleForStaticIp(c, ['github','google','builderid'])).toBe(false)
  }
})

test('Enterprise can be selected manually with the personal policy off', () => {
  const c = { id: 12, provider: 'Enterprise', authMethod: 'idc' }
  const pool = { allowedProviders: [], manualOnlyCredentialIds: [12] }
  expect(canManuallyBindStaticIp(c, pool)).toBe(true)
  expect(canManuallyBindStaticIp({ ...c, id: 13 }, pool)).toBe(false)
  expect(canManuallyBindStaticIp(c, undefined)).toBe(false)
  expect(eligibleForStaticIp(c, [])).toBe(false)
})
