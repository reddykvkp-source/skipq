import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  buildCustomerAccounts,
  buildVendorAccounts,
  DEMO_CUSTOMER,
  DEMO_CUSTOMERS,
  DEMO_CUSTOMER_PASSWORD,
  hashPassword,
  makeCustomerId,
  razorpayKeysFromEnv,
  validateCustomerSignup,
  validatePasswordChange,
  verifyPassword,
  verifyRazorpaySignature,
} from './trayServer.js';

function sign(orderId, paymentId, secret) {
  return createHmac('sha256', secret).update(`${orderId}|${paymentId}`).digest('hex');
}

describe('verifyRazorpaySignature', () => {
  const secret = 'test_secret';

  it('accepts a matching signature', () => {
    const signature = sign('order_123', 'pay_456', secret);
    expect(
      verifyRazorpaySignature({ orderId: 'order_123', paymentId: 'pay_456', signature, keySecret: secret }),
    ).toBe(true);
  });

  it('rejects a wrong signature', () => {
    const signature = sign('order_123', 'pay_456', 'other_secret');
    expect(
      verifyRazorpaySignature({ orderId: 'order_123', paymentId: 'pay_456', signature, keySecret: secret }),
    ).toBe(false);
  });

  it('rejects a signature made for another payment', () => {
    const signature = sign('order_123', 'pay_999', secret);
    expect(
      verifyRazorpaySignature({ orderId: 'order_123', paymentId: 'pay_456', signature, keySecret: secret }),
    ).toBe(false);
  });

  it('rejects missing values', () => {
    expect(verifyRazorpaySignature({ orderId: '', paymentId: 'p', signature: 's', keySecret: secret })).toBe(false);
    expect(verifyRazorpaySignature({ orderId: 'o', paymentId: 'p', signature: 's', keySecret: '' })).toBe(false);
    expect(verifyRazorpaySignature({})).toBe(false);
  });
});

describe('razorpayKeysFromEnv', () => {
  it('reads keys from the environment and defaults to empty strings', () => {
    expect(razorpayKeysFromEnv({ RAZORPAY_KEY_ID: 'rzp_test_1', RAZORPAY_KEY_SECRET: 'abc' })).toEqual({
      keyId: 'rzp_test_1',
      keySecret: 'abc',
    });
    expect(razorpayKeysFromEnv({})).toEqual({ keyId: '', keySecret: '' });
  });
});

describe('passwords', () => {
  it('checks the right password and rejects the wrong one', () => {
    const { salt, hash } = hashPassword('tray1234');
    expect(hash).not.toContain('tray1234');
    expect(hash).toHaveLength(128);
    expect(verifyPassword('tray1234', salt, hash)).toBe(true);
    expect(verifyPassword('wrong', salt, hash)).toBe(false);
    expect(verifyPassword('', salt, hash)).toBe(false);
  });

  it('uses a new salt for each hash', () => {
    const first = hashPassword('tray1234');
    const second = hashPassword('tray1234');
    expect(first.salt).not.toBe(second.salt);
    expect(first.hash).not.toBe(second.hash);
  });

  it('rejects missing values', () => {
    expect(verifyPassword('tray1234', '', '')).toBe(false);
    expect(verifyPassword('tray1234', 'salt', 'not-a-hash')).toBe(false);
  });
});

describe('buildVendorAccounts', () => {
  it('creates one account for each canteen with hashed passwords', () => {
    const accounts = buildVendorAccounts('secret123');
    expect(accounts.length).toBeGreaterThanOrEqual(13);
    expect(new Set(accounts.map((account) => account.vendorId)).size).toBe(accounts.length);
    expect(accounts.map((account) => account.vendorId)).toContain('dosa-junction');
    for (const account of accounts) {
      expect(account.passwordHash).not.toBe('secret123');
      expect(verifyPassword('secret123', account.salt, account.passwordHash)).toBe(true);
    }
  });
});

describe('buildCustomerAccounts', () => {
  it('creates one account per demo customer with hashed passwords', () => {
    const accounts = buildCustomerAccounts(DEMO_CUSTOMER_PASSWORD);
    expect(accounts).toHaveLength(DEMO_CUSTOMERS.length);
    expect(accounts.length).toBeGreaterThanOrEqual(2);
    expect(accounts[0].customerId).toBe(DEMO_CUSTOMER.customerId);
    expect(new Set(accounts.map((account) => account.customerId)).size).toBe(accounts.length);
    for (const account of accounts) {
      expect(account.passwordHash).not.toBe(DEMO_CUSTOMER_PASSWORD);
      expect(verifyPassword(DEMO_CUSTOMER_PASSWORD, account.salt, account.passwordHash)).toBe(true);
      expect(verifyPassword('wrong', account.salt, account.passwordHash)).toBe(false);
    }
  });
});

describe('customer sign up and password rules', () => {
  it('accepts good sign up details and rejects bad ones', () => {
    expect(
      validateCustomerSignup({ name: 'Maya Iyer', email: 'maya@campus.edu', password: 'longenough' }),
    ).toBe('');
    expect(validateCustomerSignup({ name: '', email: 'maya@campus.edu', password: 'longenough' })).toBe(
      'Add your name.',
    );
    expect(validateCustomerSignup({ name: 'Maya', email: 'not-an-email', password: 'longenough' })).toBe(
      'Enter a valid email.',
    );
    expect(validateCustomerSignup({ name: 'Maya', email: 'maya@campus.edu', password: 'short' })).toBe(
      'Use at least 8 characters for your password.',
    );
  });

  it('makes a unique customer ID from the name or email', () => {
    expect(makeCustomerId('Maya Iyer', 'maya@campus.edu', [])).toBe('maya-iyer');
    expect(makeCustomerId('Maya Iyer', 'maya@campus.edu', ['maya-iyer'])).toBe('maya-iyer-2');
    expect(makeCustomerId('Maya Iyer', 'maya@campus.edu', ['maya-iyer', 'maya-iyer-2'])).toBe(
      'maya-iyer-3',
    );
    expect(makeCustomerId('!!!', 'zed.k@campus.edu', [])).toBe('zedk');
    expect(makeCustomerId('Dosa Lover', 'dosa@campus.edu', ['dosa-junction'])).toBe('dosa-lover');
    expect(makeCustomerId('abcdefghijklmnopqrstuvw-yz', 'long@campus.edu', [])).toBe(
      'abcdefghijklmnopqrstuvw',
    );
  });

  it('checks password change details', () => {
    expect(validatePasswordChange('tray1234', 'newpass99')).toBe('');
    expect(validatePasswordChange('', 'newpass99')).toBe('Enter your current password.');
    expect(validatePasswordChange('tray1234', 'short')).toBe(
      'Use at least 8 characters for your new password.',
    );
    expect(validatePasswordChange('tray1234', 'tray1234')).toBe(
      'Pick a new password that is different from your current one.',
    );
  });
});
