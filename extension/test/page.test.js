"use strict";
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { test } = require("node:test");
const { createContext, runInContext } = require("node:vm");
const P99 = require("../lib.js");

const origin = "https://example.com";
const source = readFileSync(require.resolve("../page.js"), "utf8");

function loginPage() {
  class Input {
    constructor(form, type) {
      this.form = form;
      this.type = type;
      this.isConnected = true;
      this.value = "";
    }

    get value() { return this.text; }
    set value(text) { this.text = text; }
    getBoundingClientRect() { return { width: 100, height: 24 }; }
    dispatchEvent() {}
    hasAttribute() { return false; }
    getAttribute() { return null; }
  }

  const form = {
    action: origin + "/login", method: "post", isConnected: true,
    querySelectorAll() { return this.elements; },
  };
  const password = new Input(form, "password");
  form.elements = [password];
  const location = { origin, href: origin + "/login" };
  const document = {
    activeElement: password, prerendering: false,
    querySelectorAll() { return form.elements; },
  };
  const P99Detect = {
    run: () => [{ form, type: "login", fields: [{ el: password, type: "password" }] }],
  };
  const context = createContext({
    URL, document, location, P99, P99Detect, HTMLInputElement: Input,
    HTMLSelectElement: class {}, HTMLTextAreaElement: class {}, Event: class {},
    getComputedStyle: () => ({ display: "block", visibility: "visible" }),
  });
  runInContext(source, context);
  return { api: context.__p99, document, form, location, password, Input };
}

test("fills the original field only for an active request", () => {
  const { api, password } = loginPage();
  assert.equal(api.probe("one", origin, null).mode, "login");
  assert.equal(api.fill("one", origin, { password: "test password" }, true), true);
  assert.equal(password.value, "test password");
  assert.equal(api.fill("one", origin, { password: "another value" }, true), false);
});

test("stops filling when the route, form destination or original field changes", () => {
  for (const update of [
    ({ location }) => { location.href = origin + "/account"; },
    ({ form }) => { form.action = origin + "/other-action"; },
    ({ password, form, document, Input }) => {
      password.isConnected = false;
      form.elements = [new Input(form, "password")];
      document.activeElement = form.elements[0];
    },
  ]) {
    const page = loginPage();
    assert.equal(page.api.probe("one", origin, null).mode, "login");
    update(page);
    assert.equal(page.api.fill("one", origin, { password: "test password" }, false), false);
    assert.equal(page.password.value, "");
    assert.equal(page.form.elements[0].value, "");
  }
});

test("an inline selection stays on the field the user selected", () => {
  const { api, document, form, password, Input } = loginPage();
  const focused = new Input(form, "password");
  form.elements.push(focused);
  document.activeElement = focused;
  api.select("selected", password);
  assert.equal(api.probe("selected", origin, null, true).mode, "login");
  api.fill("selected", origin, { password: "test password" }, true);
  assert.equal(password.value, "test password");
  assert.equal(focused.value, "");
  assert.equal(api.probe("selected", origin, null, true), null);
});
