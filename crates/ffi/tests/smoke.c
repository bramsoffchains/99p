/* Checks that p99.h matches the Rust staticlib: compiled and run in CI. */
#include <stdio.h>
#include <string.h>
#include "p99.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #x); return 1; } } while (0)

static int touches = 0;
static void on_touch(void *ctx) { (void)ctx; touches++; }

int main(void) {
  P99Buf b = {0};
  CHECK(p99_mock_enable(1, 1, 0) == P99_OK);
  CHECK(p99_list_cards(&b) == P99_OK);
  CHECK(strstr((char *)b.ptr, "\"has_vault\":true") != NULL);
  p99_buf_free(b);

  P99Session *s = NULL;
  CHECK(p99_open("mock:0", &s) == P99_OK);
  p99_set_touch_callback(s, on_touch, NULL);
  const char *pass = "correct horse battery staple";
  CHECK(p99_unlock(s, (const uint8_t *)pass, strlen(pass)) == P99_OK);
  CHECK(touches == 1 && p99_is_unlocked(s));

  const char *entry = "{\"kind\":1,\"name\":\"C\",\"hosts\":[\"c.example\"],"
                      "\"fields\":[{\"kind\":2,\"value\":\"pw\"}]}";
  uint64_t id = 0;
  CHECK(p99_upsert_entry(s, (const uint8_t *)entry, strlen(entry), &id) == P99_OK);
  CHECK(p99_reveal_field(s, id, 0, &b) == P99_OK);
  CHECK(b.len == 2 && memcmp(b.ptr, "pw", 2) == 0);
  p99_buf_free(b);

  /* Backup key, sync, .99p and plaintext round trips. */
  CHECK(p99_mock_enable(1, 0, 0) == P99_OK);
  CHECK(p99_clone_to(s, "mock:1", "Backup") == P99_OK);
  CHECK(p99_known_keys(s, &b) == P99_OK);
  CHECK(strstr((char *)b.ptr, "\"label\":\"Backup\"") != NULL);
  p99_buf_free(b);
  uint32_t rel = 9;
  CHECK(p99_sync_with(s, "mock:1", &rel) == P99_OK && rel == 0);
  P99Buf file = {0}, rk = {0};
  CHECK(p99_export_backup(s, 1, &file, &rk) == P99_OK && rk.len > 0);
  char rks[128] = {0};
  memcpy(rks, rk.ptr, rk.len < 127 ? rk.len : 127);
  uint32_t count = 0;
  CHECK(p99_import_backup(s, file.ptr, file.len, (const uint8_t *)pass, strlen(pass), rks, &count) == P99_OK);
  CHECK(count == 5);
  p99_buf_free(file);
  p99_buf_free(rk);
  CHECK(p99_export_plain(s, 1, &b) == P99_OK);
  P99Buf res = {0};
  CHECK(p99_import_plain(s, b.ptr, b.len, &res) == P99_OK);
  CHECK(strstr((char *)res.ptr, "\"imported\":5") != NULL);
  p99_buf_free(res);
  p99_buf_free(b);

  CHECK(p99_gen_passphrase(6, '-', &b) == P99_OK);
  p99_buf_free(b);
  CHECK(p99_mock_set_present("mock:0", 0) == P99_OK);
  CHECK(!p99_is_unlocked(s));
  p99_close(s);

  CHECK(p99_mock_enable(1, 0, 0) == P99_OK);
  CHECK(p99_provision_with_options("mock:2", (const uint8_t *)pass, strlen(pass), NULL, 1, 0, &s) == P99_ERR_INVALID);
  CHECK(p99_provision_with_options("mock:2", (const uint8_t *)pass, strlen(pass), NULL, 1, 5, &s) == P99_OK);
  CHECK(p99_capacity(s, &b) == P99_OK);
  CHECK(strstr((char *)b.ptr, "\"mode\":\"single\"") != NULL);
  p99_buf_free(b);
  CHECK(p99_set_single_bank(s, 0) == P99_OK);
  p99_close(s);
  CHECK(p99_open("mock:2", &s) == P99_OK);
  CHECK(p99_set_single_bank(s, 1) == P99_ERR_LOCKED);
  CHECK(p99_unlock(s, (const uint8_t *)pass, strlen(pass)) == P99_OK);
  uint32_t left = 0, limit = 0;
  CHECK(p99_pin_attempts(s, &left, &limit) == P99_OK && left == 5 && limit == 5);
  CHECK(p99_capacity(s, &b) == P99_OK);
  CHECK(strstr((char *)b.ptr, "\"mode\":\"ab\"") != NULL);
  p99_buf_free(b);

  CHECK(p99_mock_enable(1, 0, 0) == P99_OK);
  CHECK(p99_clone_to_with_pin_attempts(s, "mock:3", NULL, 2) == P99_OK);
  P99Session *clone = NULL;
  CHECK(p99_open("mock:3", &clone) == P99_OK);
  CHECK(p99_pin_attempts(clone, &left, &limit) == P99_OK && left == 2 && limit == 2);
  p99_close(clone);

  const char *bitwarden = "{\"encrypted\":false,\"items\":["
    "{\"type\":1,\"name\":\"Example\",\"login\":{\"password\":\"synthetic\","
    "\"uris\":[{\"uri\":\"https://example.com/\"}]}},{\"type\":2}]}";
  CHECK(p99_import_bitwarden(s, (const uint8_t *)bitwarden, strlen(bitwarden), NULL, 0, &b) == P99_OK);
  CHECK(strstr((char *)b.ptr, "\"imported\":1") != NULL);
  CHECK(strstr((char *)b.ptr, "\"line\":2") != NULL);
  p99_buf_free(b);

  CHECK(p99_list_cards(&b) == P99_OK);
  const char *target = strstr((char *)b.ptr, "\"id\":\"mock:2\",\"serial\":");
  unsigned serial = 0;
  CHECK(target && sscanf(target, "\"id\":\"mock:2\",\"serial\":%u", &serial) == 1 && serial != 0);
  p99_buf_free(b);
  p99_lock(s);
  CHECK(p99_reset_piv(s, serial + 1) == P99_ERR_INVALID);
  CHECK(p99_pin_attempts(s, &left, &limit) == P99_OK && left == 5);
  CHECK(p99_reset_piv(s, serial) == P99_OK);
  CHECK(!p99_is_unlocked(s));
  CHECK(p99_unlock(s, (const uint8_t *)pass, strlen(pass)) == P99_ERR_NO_VAULT);
  p99_close(s);
  CHECK(p99_provision("mock:2", (const uint8_t *)pass, strlen(pass), NULL, &s) == P99_OK);
  p99_close(s);
  puts("ffi smoke ok");
  return 0;
}
