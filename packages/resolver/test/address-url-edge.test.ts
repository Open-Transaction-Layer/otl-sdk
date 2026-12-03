import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { isPrivateAddress } from '../src/address.ts';
import { didDocumentUrl, didLogUrl, parseDid, statusListUrl, whoisUrl } from '../src/url.ts';

const SCID = 'QmTestScid1111111111111111111111111111111111111';

describe('IPv4 block boundaries (spec 2.4, 4.4)', () => {
  it('treats the first and last address of each blocked range as blocked', () => {
    const blocked = [
      '0.0.0.0',
      '0.255.255.255',
      '10.0.0.0',
      '10.255.255.255',
      '100.64.0.0',
      '100.127.255.255',
      '127.0.0.0',
      '127.255.255.255',
      '169.254.0.0',
      '169.254.255.255',
      '172.16.0.0',
      '172.31.255.255',
      '192.0.0.0',
      '192.0.0.255',
      '192.0.2.0',
      '192.0.2.255',
      '192.168.0.0',
      '192.168.255.255',
      '198.18.0.0',
      '198.19.255.255',
      '198.51.100.0',
      '198.51.100.255',
      '203.0.113.0',
      '203.0.113.255',
      '224.0.0.0',
      '239.255.255.255',
      '240.0.0.0',
      '255.255.255.255',
    ];
    for (const address of blocked) assert.equal(isPrivateAddress(address), true, address);
  });

  it('treats the neighbours just outside each blocked range as public', () => {
    const public_ = [
      '1.0.0.0',
      '9.255.255.255',
      '11.0.0.0',
      '100.63.255.255',
      '100.128.0.0',
      '126.255.255.255',
      '128.0.0.0',
      '169.253.255.255',
      '169.255.0.0',
      '172.15.255.255',
      '172.32.0.0',
      '192.0.1.1',
      '192.0.3.0',
      '192.167.255.255',
      '192.169.0.0',
      '198.17.255.255',
      '198.20.0.0',
      '198.51.101.0',
      '203.0.114.0',
      '223.255.255.255',
    ];
    for (const address of public_) assert.equal(isPrivateAddress(address), false, address);
  });
});

describe('IPv6 classification (spec 2.4, 4.4)', () => {
  it('classifies IPv4-mapped and NAT64 addresses by the IPv4 address they embed', () => {
    assert.equal(isPrivateAddress('::ffff:10.0.0.5'), true);
    assert.equal(isPrivateAddress('::ffff:8.8.8.8'), false);
    assert.equal(isPrivateAddress('64:ff9b::10.0.0.1'), true);
    assert.equal(isPrivateAddress('64:ff9b::8.8.8.8'), false);
  });

  it('refuses the IPv4-translated form outright, whatever address it carries', () => {
    // ::ffff:0:0/96 is outside global unicast, so even a public embedded address is refused.
    assert.equal(isPrivateAddress('::ffff:0:8.8.8.8'), true);
  });

  it('classifies 6to4 addresses by the IPv4 address in bits 16 to 48', () => {
    assert.equal(isPrivateAddress('2002:0808:0808::1'), false);
    assert.equal(isPrivateAddress('2002:0a00:0001::1'), true);
  });

  it('refuses the Teredo and documentation prefixes inside global unicast', () => {
    assert.equal(isPrivateAddress('2001::1'), true);
    assert.equal(isPrivateAddress('2001:1ff::1'), true);
    assert.equal(isPrivateAddress('2001:200::1'), false);
    assert.equal(isPrivateAddress('2001:db8::1'), true);
    assert.equal(isPrivateAddress('2001:db7:ffff::1'), false);
    assert.equal(isPrivateAddress('3fff:fff::1'), true);
    assert.equal(isPrivateAddress('3fff:1000::1'), false);
  });

  it('keeps public global unicast public', () => {
    assert.equal(isPrivateAddress('2000::1'), false);
    assert.equal(isPrivateAddress('3ffe::1'), false);
    assert.equal(isPrivateAddress('2606:4700::1111'), false);
  });

  it('refuses the unspecified and compatibility forms', () => {
    assert.equal(isPrivateAddress('::'), true);
    assert.equal(isPrivateAddress('::2'), true);
    assert.equal(isPrivateAddress('::0.0.0.0'), true);
  });

  it('refuses multicast, link-local and unique-local IPv6 without listing each', () => {
    for (const address of ['ff02::1', 'fe80::1', 'fc00::1', '1::1']) {
      assert.equal(isPrivateAddress(address), true, address);
    }
  });

  it('classifies a full-length address that has no run of zeros to compress', () => {
    assert.equal(isPrivateAddress('2606:4700:4700:1:2:3:4:5'), false);
    assert.equal(isPrivateAddress('fd00:1:2:3:4:5:6:7'), true);
  });

  it('classifies an address whose compressed form ends in ::', () => {
    assert.equal(isPrivateAddress('2606:4700::'), false);
  });
});

describe('address text forms', () => {
  it('reads an address in brackets, and one with a zone identifier', () => {
    assert.equal(isPrivateAddress('[::1]'), true);
    assert.equal(isPrivateAddress('[127.0.0.1]'), true);
    assert.equal(isPrivateAddress('[2606:4700::1111]'), false);
    assert.equal(isPrivateAddress('fe80::1%eth0'), true);
    assert.equal(isPrivateAddress('[fe80::1%eth0]'), true);
    assert.equal(isPrivateAddress('::1%lo0'), true);
  });

  it('does not classify an unclosed bracket as an address', () => {
    assert.equal(isPrivateAddress('[::1'), false);
  });

  it('does not classify text that is not an IP literal', () => {
    assert.equal(isPrivateAddress(''), false);
    assert.equal(isPrivateAddress('localhost'), false);
    assert.equal(isPrivateAddress('1::2:3:4:5:6:7:8'), false, 'not a valid address, so not classified');
  });
});

describe('URL construction from a parsed DID (spec 2.3)', () => {
  const did = `did:webvh:${SCID}:vasp.example.com`;
  const withPath = `did:webvh:${SCID}:example.com:dids:issuer`;

  it('accepts an already-parsed DID wherever a DID string is accepted', () => {
    const parsed = parseDid(did);
    assert.equal(didLogUrl(parsed), didLogUrl(did));
    assert.equal(didDocumentUrl(parsed), didDocumentUrl(did));
    assert.equal(whoisUrl(parsed), whoisUrl(did));
    assert.equal(statusListUrl(parsed), statusListUrl(did));
  });

  it('keeps the path segments of a parsed DID', () => {
    const parsed = parseDid(withPath);
    assert.equal(didLogUrl(parsed), 'https://example.com/dids/issuer/did.jsonl');
    assert.equal(didDocumentUrl(parsed), 'https://example.com/dids/issuer/did.json');
    assert.equal(whoisUrl(parsed), 'https://example.com/dids/issuer/whois.vp');
    assert.equal(statusListUrl(parsed, 7), 'https://example.com/dids/issuer/status-lists/7');
  });

  it('takes a numeric status list identifier, and encodes a textual one', () => {
    assert.equal(statusListUrl(did, 7), 'https://vasp.example.com/.well-known/status-lists/7');
    assert.equal(statusListUrl(did, 'a b/c'), 'https://vasp.example.com/.well-known/status-lists/a%20b%2Fc');
  });
});
