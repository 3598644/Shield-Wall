import assert from "node:assert/strict";
import { test } from "node:test";
import { customerPage, customersCsv, fakeCustomer, peopleOf } from "../src/fakes.ts";

const shop = peopleOf("example.com");

test("nobody on the list can be real", () => {
  for (let n = 0; n < 500; n++) {
    const { email, phone } = fakeCustomer(shop, n);
    assert.match(email, /@example\.com$/);
    assert.match(phone, /^\(\d{3}\) 555-01\d\d$/);
  }
});

test("the list is the same every time it's read", () => {
  assert.deepEqual(customerPage(shop, 3, 25), customerPage(peopleOf("example.com"), 3, 25));
  assert.deepEqual(customerPage(shop, 2, 10).customers[0], fakeCustomer(shop, 10));
});

test("two sites never show the same list", () => {
  const other = peopleOf("example.org");
  assert.notEqual(other.count, shop.count);
  assert.notDeepEqual(fakeCustomer(other, 0), fakeCustomer(shop, 0));
});

test("the list has a believable size and an end", () => {
  assert.ok(shop.count >= 2000 && shop.count < 8000);
  const last = Math.ceil(shop.count / 100);
  assert.equal(customerPage(shop, last, 100).customers.length, shop.count - (last - 1) * 100);
  assert.equal(customerPage(shop, last + 1, 100).customers.length, 0);
});

test("silly page numbers and sizes are put right", () => {
  assert.equal(customerPage(shop, -5, 25).page, 1);
  assert.equal(customerPage(shop, Number.NaN, 25).page, 1);
  assert.equal(customerPage(shop, 1, 1e9).customers.length, 100);
  assert.equal(customerPage(shop, 1, 0).customers.length, 1);
});

test("the download has one line per person and a header", () => {
  const lines = customersCsv(shop, 40).trim().split("\n");
  assert.equal(lines.length, 41);
  assert.match(lines[0], /^id,name,email,phone/);
});
