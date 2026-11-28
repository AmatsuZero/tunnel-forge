#include "../../android/app/src/main/cpp/ikev1.c"
#include <assert.h>
int tunnel_should_stop(void) { return 0; }
int util_protect_fd(int fd) {
  (void)fd;
  return 0;
}
void tunnel_log(const char *fmt, ...) { (void)fmt; }
void tunnel_engine_log(int prio, const char *tag, const char *fmt, ...) {
  (void)prio;
  (void)tag;
  (void)fmt;
}

static size_t fixture_encrypt(ike_session_t *ike, uint8_t *wire, uint32_t mid, uint8_t exch, uint8_t flags,
                              const uint8_t *plain, size_t len, const uint8_t *iv_in) {
  uint8_t key[24], iv[16];
  size_t block = ike->p1_aes ? 16 : 8, enc_len = 0;
  if (ike->p1_aes) {
    assert(derive_aes128_key(ike->skeyid_e, key) == 0);
    qm_first_iv_aes(ike->iv_phase1, mid, iv);
  } else {
    assert(derive_3des_key(ike->skeyid_e, key) == 0);
    qm_first_iv_sha1(ike->iv_phase1, mid, iv);
  }
  if (iv_in)
    memcpy(iv, iv_in, block);
  memset(wire, 0, 4);
  memcpy(wire + 4, ike->icookie, 8);
  memcpy(wire + 12, ike->rcookie, 8);
  wire[20] = IKE_PT_HASH;
  wire[21] = 0x10;
  wire[22] = exch;
  wire[23] = IKE_FLAG_ENC | flags;
  util_write_be32(wire + 24, mid);
  int rc = ike->p1_aes ? isakmp_aes128_encrypt(key, iv, plain, len, wire + 32, &enc_len)
                       : isakmp_3des_encrypt(key, iv, plain, len, wire + 32, &enc_len);
  assert(rc == 0);
  util_write_be32(wire + 28, 28 + enc_len);
  return 32 + enc_len;
}

static size_t fixture_hash1_packet(ike_session_t *ike, uint8_t *wire, uint32_t mid, uint8_t exch, uint8_t flags,
                                   uint8_t *plain, size_t len, int corrupt) {
  uint8_t input[512];
  assert(len <= sizeof(input));
  util_write_be32(input, mid);
  memcpy(input + 4, plain + 24, len - 24);
  assert(prf_hmac_sha1(ike->skeyid_a, 20, input, len - 20, plain + 4) == 0);
  if (corrupt)
    plain[4] ^= 1;
  return fixture_encrypt(ike, wire, mid, exch, flags, plain, len, NULL);
}

static size_t fixture_info(ike_session_t *ike, uint8_t *wire, uint32_t mid, int is_delete, uint32_t spi, int corrupt) {
  uint8_t plain[40] = {0};
  plain[0] = is_delete ? IKE_PT_DELETE : IKE_PT_NOTIFY;
  util_write_be16(plain + 2, 24);
  util_write_be16(plain + 26, 16);
  util_write_be32(plain + 28, 1);
  plain[32] = 3;
  plain[33] = 4;
  util_write_be16(plain + 34, is_delete ? 1 : 16384);
  util_write_be32(plain + 36, spi);
  return fixture_hash1_packet(ike, wire, mid, IKE_EXCH_INFO, 0, plain, sizeof(plain), corrupt);
}

static void test_qm_commit_ack_in_quick_mode(int aes) {
  int client = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  int peer = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  assert(client >= 0 && peer >= 0);
  struct sockaddr_in client_addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  struct sockaddr_in peer_addr = client_addr;
  socklen_t client_len = sizeof(client_addr), peer_len = sizeof(peer_addr);
  assert(bind(client, (struct sockaddr *)&client_addr, client_len) == 0);
  assert(bind(peer, (struct sockaddr *)&peer_addr, peer_len) == 0);
  assert(getsockname(client, (struct sockaddr *)&client_addr, &client_len) == 0);
  assert(getsockname(peer, (struct sockaddr *)&peer_addr, &peer_len) == 0);

  const uint32_t mid = 0x123456u;
  ike_session_t ike = {.nat_t = 1, .p1_aes = aes, .initial_qm_mid = mid, .skeyid_a_len = 20, .skeyid_e_len = 20};
  memset(ike.icookie, 0x11, 8);
  memset(ike.rcookie, 0x22, 8);
  memset(ike.skeyid_a, 0x33, 20);
  memset(ike.skeyid_e, 0x44, 20);
  memset(ike.iv_phase1, 0x66, sizeof(ike.iv_phase1));
  esp_keys_t esp = {.ike = &ike, .udp_encap = 1, .spi_i = 0x11223344, .spi_r = 0x55667788};
  uint8_t qm3_plain[24] = {0}, qm3[128], notify[40] = {0}, hash_input[20], ack[128], rx[256];
  util_write_be16(qm3_plain + 2, sizeof(qm3_plain));
  size_t qm3_len = fixture_encrypt(&ike, qm3, mid, IKE_EXCH_QUICK, IKE_FLAG_COMMIT, qm3_plain, sizeof(qm3_plain), NULL);
  size_t block = aes ? 16u : 8u;

  notify[0] = IKE_PT_NOTIFY;
  util_write_be16(notify + 2, 24);
  util_write_be16(notify + 26, 16);
  util_write_be32(notify + 28, 1);
  notify[32] = 3;
  notify[33] = 4;
  util_write_be16(notify + 34, 16384);
  util_write_be32(notify + 36, esp.spi_i);
  util_write_be32(hash_input, mid);
  memcpy(hash_input + 4, notify + 24, 16);
  assert(prf_hmac_sha1(ike.skeyid_a, 20, hash_input, sizeof(hash_input), notify + 4) == 0);
  notify[4] ^= 1;
  size_t bad_len = fixture_encrypt(&ike, ack, mid, IKE_EXCH_QUICK, IKE_FLAG_COMMIT, notify, sizeof(notify),
                                   qm3 + qm3_len - block);
  assert(!ike_qm3_accept_chained_connected(&ike, &esp, ack + 4, bad_len - 4, qm3 + 4, qm3_len - 4));
  util_write_be32(notify + 36, 0xaabbccddu);
  memcpy(hash_input + 4, notify + 24, 16);
  assert(prf_hmac_sha1(ike.skeyid_a, 20, hash_input, sizeof(hash_input), notify + 4) == 0);
  bad_len = fixture_encrypt(&ike, ack, mid, IKE_EXCH_QUICK, IKE_FLAG_COMMIT, notify, sizeof(notify),
                            qm3 + qm3_len - block);
  assert(!ike_qm3_accept_chained_connected(&ike, &esp, ack + 4, bad_len - 4, qm3 + 4, qm3_len - 4));
  util_write_be32(notify + 36, esp.spi_i);
  memcpy(hash_input + 4, notify + 24, 16);
  assert(prf_hmac_sha1(ike.skeyid_a, 20, hash_input, sizeof(hash_input), notify + 4) == 0);
  size_t ack_len = fixture_encrypt(&ike, ack, mid, IKE_EXCH_QUICK, IKE_FLAG_COMMIT, notify, sizeof(notify),
                                   qm3 + qm3_len - block);
  assert(sendto(peer, ack, ack_len, 0, (struct sockaddr *)&client_addr, client_len) == (ssize_t)ack_len);

  uint8_t aeskey[16], deskey[24];
  assert(derive_aes128_key(ike.skeyid_e, aeskey) == 0);
  assert(derive_3des_key(ike.skeyid_e, deskey) == 0);
  assert(ike_qm3_finish_recv_loop(client, (struct sockaddr *)&peer_addr, peer_len, qm3 + 4, qm3_len - 4, rx,
                                  sizeof(rx), 1, mid, aes, aeskey, deskey, ike.iv_phase1, &ike, &esp, 1) == 0);
  close(peer);
  close(client);
}

static void test_peer_qm(int aes, int commit, int translated) {
  int client = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  int peer = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  assert(client >= 0 && peer >= 0);
  struct sockaddr_in addr = {.sin_family = AF_INET};
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  assert(bind(peer, (struct sockaddr *)&addr, sizeof(addr)) == 0);
  socklen_t addr_len = sizeof(addr);
  assert(getsockname(peer, (struct sockaddr *)&addr, &addr_len) == 0);

  ike_session_t ike = {.nat_t = 1,
                       .p1_aes = aes,
                       .esp_fd = client,
                       .peer_len = addr_len,
                       .initial_qm_mid = 10,
                       .skeyid_a_len = 20,
                       .skeyid_d_len = 20,
                       .skeyid_e_len = 20};
  memcpy(&ike.peer, &addr, addr_len);
  memset(ike.icookie, 0x11, 8);
  memset(ike.rcookie, 0x22, 8);
  memset(ike.skeyid_a, 0x33, 20);
  memset(ike.skeyid_d, 0x44, 20);
  memset(ike.skeyid_e, 0x55, 20);
  memset(ike.iv_phase1, 0x66, sizeof(ike.iv_phase1));
  esp_keys_t esp = {.ike = &ike,
                    .udp_encap = 1,
                    .enc_key_len = 16,
                    .spi_i = 0x11223344,
                    .spi_r = 0x55667788,
                    .seq_i = 19,
                    .ip_src = {192, 0, 2, 1},
                    .ip_dst = {192, 0, 2, 2}};
  const uint32_t mid = 12, proposal_spi = 0x12345678;
  uint8_t wire[512], raw[512], duplicate[512];
  size_t len = fixture_info(&ike, wire, 10, 0, esp.spi_i, 1);
  assert(ikev1_handle_datagram(&ike, &esp, wire, len) == 1);
  len = fixture_info(&ike, wire, 11, 0, esp.spi_i, 0);
  assert(ikev1_handle_datagram(&ike, &esp, wire, len) == 1);
  len = fixture_info(&ike, wire, 10, 0, proposal_spi, 0);
  assert(ikev1_handle_datagram(&ike, &esp, wire, len) == 1);
  len = fixture_info(&ike, wire, 10, 0, esp.spi_i, 0);
  assert(ikev1_handle_datagram(&ike, &esp, wire, len) == 2);

  uint8_t offer[160] = {0};
  offer[0] = IKE_PT_SA;
  util_write_be16(offer + 2, 24);
  size_t sa_len = build_p2_esp_sa(offer + 28, sizeof(offer) - 28, proposal_spi);
  offer[24] = IKE_PT_NONCE;
  util_write_be16(offer + 26, sa_len + 4);
  size_t ni = 28 + sa_len;
  offer[ni] = IKE_PT_ID;
  util_write_be16(offer + ni + 2, 20);
  memset(offer + ni + 4, 0x77, 16);
  size_t id = ni + 20;
  offer[id] = IKE_PT_ID;
  util_write_be16(offer + id + 2, 12);
  offer[id + 4] = 1;
  offer[id + 5] = 17;
  util_write_be16(offer + id + 6, 1701);
  memcpy(offer + id + 8, esp.ip_dst, 4);
  offer[id + 16] = 1;
  offer[id + 17] = 17;
  util_write_be16(offer + id + 14, 12);
  if (translated) {
    const uint8_t negotiated[4] = {198, 51, 100, 20};
    memcpy(ike.initial_qm_client_id, negotiated, sizeof(negotiated));
    memcpy(offer + id + 20, negotiated, sizeof(negotiated));
    offer[id + 23] ^= 1;
    util_write_be16(offer + id + 18, 1701);
    len = fixture_hash1_packet(&ike, wire, 14, IKE_EXCH_QUICK, 0, offer, id + 24, 0);
    assert(ikev1_handle_datagram(&ike, &esp, wire, len) == 1);
    assert(ike.peer_qm.state == IKE_PEER_QM_EMPTY);
    offer[id + 23] ^= 1;
  } else {
    memcpy(offer + id + 20, esp.ip_src, 4);
  }
  util_write_be16(offer + id + 18, 443);
  len = fixture_hash1_packet(&ike, wire, 13, IKE_EXCH_QUICK, 0, offer, id + 24, 0);
  assert(ikev1_handle_datagram(&ike, &esp, wire, len) == 1);
  assert(ike.peer_qm.state == IKE_PEER_QM_EMPTY);
  util_write_be16(offer + id + 18, translated ? 1701 : 0);
  len = fixture_hash1_packet(&ike, wire, mid, IKE_EXCH_QUICK, commit ? IKE_FLAG_COMMIT : 0, offer, id + 24, 0);
  assert(ikev1_handle_datagram(&ike, &esp, wire, len) == 1);
  assert(esp.spi_i == 0x11223344 && esp.seq_i == 19);
  struct pollfd rx = {.fd = peer, .events = POLLIN};
  assert(poll(&rx, 1, 500) == 1);
  ssize_t n = recv(peer, raw, sizeof(raw), 0);
  assert(n > 32 && util_read_be32(raw + 24) == mid);
  assert(ikev1_handle_datagram(&ike, &esp, wire, len) == 1);
  assert(poll(&rx, 1, 500) == 1);
  assert(recv(peer, duplicate, sizeof(duplicate), 0) == n && memcmp(raw, duplicate, (size_t)n) == 0);

  uint8_t qm2[2048], tail[16];
  size_t qm2_len = 0;
  assert(ike_control_decrypt(&ike, raw + 4, n - 4, wire + len - (aes ? 16 : 8), qm2, &qm2_len, tail) == 0);
  size_t sa_end = 24 + util_read_be16(qm2 + 26);
  const uint8_t *nr = qm2 + sa_end + 4;
  uint32_t local_spi = util_read_be32(qm2 + 44);
  assert(qm2[43] == 1 && local_spi != esp.spi_r && local_spi >= 256);
  assert(qm2_len >= sa_end + 44);
  uint8_t input[256], hash[20];
  util_write_be32(input, mid);
  memcpy(input + 4, offer + ni + 4, 16);
  memcpy(input + 20, qm2 + 24, sa_end + 44 - 24);
  assert(prf_hmac_sha1(ike.skeyid_a, 20, input, sa_end + 40, hash) == 0);
  assert(mbedtls_ct_memcmp(hash, qm2 + 4, 20) == 0);
  input[0] = 0;
  util_write_be32(input + 1, mid);
  memcpy(input + 5, offer + ni + 4, 16);
  memcpy(input + 21, nr, 16);
  uint8_t qm3[24] = {0};
  util_write_be16(qm3 + 2, sizeof(qm3));
  assert(prf_hmac_sha1(ike.skeyid_a, 20, input, 37, qm3 + 4) == 0);
  qm3[4] ^= 1;
  len = fixture_encrypt(&ike, wire, mid, IKE_EXCH_QUICK, 0, qm3, sizeof(qm3), tail);
  assert(ikev1_handle_datagram(&ike, &esp, wire, len) == 1 && esp.seq_i == 19);
  qm3[4] ^= 1;
  len = fixture_encrypt(&ike, wire, mid, IKE_EXCH_QUICK, 0, qm3, sizeof(qm3), tail);
  assert(ikev1_handle_datagram(&ike, &esp, wire, len) == 1);
  if (commit) {
    assert(esp.seq_i == 19);
    len = fixture_info(&ike, wire, mid, 0, local_spi, 0);
    assert(ikev1_handle_datagram(&ike, &esp, wire, len) == 2);
  }
  assert(esp.spi_i == proposal_spi && esp.spi_r == local_spi && esp.seq_i == 1);
  assert(ike.old_esp.spi_i == 0x11223344 && ike.old_esp.seq_i == 19);
  input[0] = 3;
  util_write_be32(input + 1, proposal_spi);
  assert(prf_hmac_sha1(ike.skeyid_d, 20, input, 37, hash) == 0);
  assert(memcmp(esp.enc_key, hash, 16) == 0);
  esp.seq_i = 27;
  assert(ikev1_handle_datagram(&ike, &esp, wire, len) == 1 && esp.seq_i == 27);
  len = fixture_info(&ike, wire, 14, 1, ike.old_esp.spi_i, 0);
  assert(ikev1_handle_datagram(&ike, &esp, wire, len) == 1 && ike.old_esp.spi_i == 0);
  len = fixture_info(&ike, wire, 15, 1, esp.spi_i, 1);
  assert(ikev1_handle_datagram(&ike, &esp, wire, len) == 1 && !ike.peer_deleted);
  len = fixture_info(&ike, wire, 15, 1, esp.spi_i, 0);
  assert(ikev1_handle_datagram(&ike, &esp, wire, len) == -1 && ike.peer_deleted);
  esp_keys_cleanup(&esp);
  ikev1_cleanup(&ike);
  close(client);
  close(peer);
}

int main(void) {
  test_qm_commit_ack_in_quick_mode(1);
  test_qm_commit_ack_in_quick_mode(0);
  test_peer_qm(1, 0, 0);
  test_peer_qm(0, 1, 1);
  uint8_t sa[256];
  size_t n = build_p1_sa(sa, sizeof(sa), 0);
  assert(n == 120u && sa[15] == 4);
  size_t off = 16;
  const unsigned groups[] = {14, 14, 2, 2};
  for (unsigned i = 0; i < 4; i++) {
    size_t len = util_read_be16(sa + off + 2);
    assert(len >= 8 && off + len <= n);
    assert(util_read_be16(sa + off + len - 2) == groups[i]);
    assert(sa[off] == (i == 3 ? IKE_PT_NONE : IKE_PT_T));
    off += len;
  }
  assert(off == n);

  uint8_t sa_compat[256];
  size_t n_compat = build_p1_sa(sa_compat, sizeof(sa_compat), 1);
  assert(n_compat == 168u && sa_compat[15] == 4);
  off = 16u;
  for (unsigned i = 0; i < 4; i++) {
    size_t len = util_read_be16(sa_compat + off + 2);
    assert(len >= 20u && off + len <= n_compat);
    assert(sa_compat[off] == (i == 3 ? IKE_PT_NONE : IKE_PT_T));
    assert(util_read_be16(sa_compat + off + len - 12u) == 0x800bu);
    assert(util_read_be16(sa_compat + off + len - 10u) == 0x0001u);
    assert(util_read_be16(sa_compat + off + len - 8u) == 0x000cu);
    assert(util_read_be32(sa_compat + off + len - 4u) == 28800u);
    assert(util_read_be16(sa_compat + off + len - 14u) == groups[i]);
    off += len;
  }
  assert(off == n_compat);

  uint8_t icookie[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  uint8_t mm1_pkt[512];
  size_t mm1_primary_len = ike_build_mm1_packet(mm1_pkt, sizeof(mm1_pkt), icookie, sa, n, IKE_MM1_PRIMARY);
  assert(mm1_primary_len == 172u);
  assert(util_read_be32(mm1_pkt + 24) == 172u);
  size_t mm1_compat_len = ike_build_mm1_packet(mm1_pkt, sizeof(mm1_pkt), icookie, sa_compat, n_compat, IKE_MM1_COMPAT);
  assert(mm1_compat_len == 300u);
  assert(util_read_be32(mm1_pkt + 24) == 300u);
  size_t walk = 28u;
  uint8_t np = mm1_pkt[16];
  int vid_count = 0;
  while (walk + 4u <= mm1_compat_len && np != IKE_PT_NONE) {
    uint16_t pl = util_read_be16(mm1_pkt + walk + 2u);
    assert(pl >= 4u && walk + pl <= mm1_compat_len);
    if (np == IKE_PT_VID)
      vid_count++;
    np = mm1_pkt[walk];
    walk += pl;
  }
  assert(walk == mm1_compat_len && np == IKE_PT_NONE && vid_count == 5);
  uint8_t dh[256] = {1};
  size_t size = 1;
  assert(normalize_dh_value(dh, &size, sizeof(dh), 128) == 0);
  assert(size == 128 && dh[127] == 1);
  /* A real HASH may end in zero. Decryption must not trim it with the padding. */
  uint8_t key[24] = {1}, iv[16] = {0}, plain[36] = {1}, encrypted[64], decoded[64], tail[16];
  plain[34] = 0x5e;
  size_t encrypted_len, decoded_len;
  assert(isakmp_aes128_encrypt(key, iv, plain, sizeof(plain), encrypted, &encrypted_len) == 0);
  memset(iv, 0, sizeof(iv));
  assert(isakmp_aes128_decrypt(key, iv, encrypted, encrypted_len, decoded, sizeof(decoded), &decoded_len, tail) == 0);
  assert(decoded_len >= sizeof(plain) && memcmp(decoded, plain, sizeof(plain)) == 0);
  memset(iv, 0, sizeof(iv));
  assert(isakmp_3des_encrypt(key, iv, plain, sizeof(plain), encrypted, &encrypted_len) == 0);
  memset(iv, 0, sizeof(iv));
  assert(isakmp_3des_decrypt(key, iv, encrypted, encrypted_len, decoded, sizeof(decoded), &decoded_len, tail) == 0);
  assert(decoded_len >= sizeof(plain) && memcmp(decoded, plain, sizeof(plain)) == 0);

  /* Yamaha RTX1220 MM2 leaves Next Payload = Transform (3) on its single selected Transform. */
  const uint8_t yamaha_mm2[96] = {0x5f, 0xf1, 0x75, 0xc0, 0xdf, 0x9c, 0xeb, 0x36, 0x7c, 0x1e, 0x46, 0xe2, 0x8e, 0x73,
                                  0x84, 0x2c, 0x01, 0x10, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x60,
                                  0x0d, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
                                  0x00, 0x24, 0x01, 0x01, 0x00, 0x01, 0x03, 0x00, 0x00, 0x1c, 0x01, 0x01, 0x00, 0x00,
                                  0x80, 0x01, 0x00, 0x07, 0x80, 0x0e, 0x00, 0x80, 0x80, 0x02, 0x00, 0x02, 0x80, 0x03,
                                  0x00, 0x01, 0x80, 0x04, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x14, 0x4a, 0x13, 0x1c, 0x81,
                                  0x07, 0x03, 0x58, 0x45, 0x5c, 0x57, 0x28, 0xf2, 0x0e, 0x95, 0x45, 0x2f};
  uint8_t sa2[256];
  size_t sa2_len = 0;
  int p1_aes = 0;
  unsigned dh_group = 0;
  assert(extract_mm2_p1_selection(yamaha_mm2, sizeof(yamaha_mm2), sa2, sizeof(sa2), &sa2_len, &p1_aes, &dh_group) == 0);
  assert(sa2_len == 44 && p1_aes == 1 && dh_group == 14);

  uint8_t std_mm2[72] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                         0x18, 0x01, 0x10, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0x00, 0x00,
                         0x00, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x20, 0x01,
                         0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x18, 0x04, 0x01, 0x00, 0x00, 0x80, 0x01, 0x00, 0x05,
                         0x80, 0x02, 0x00, 0x02, 0x80, 0x03, 0x00, 0x01, 0x80, 0x04, 0x00, 0x02};
  assert(extract_mm2_p1_selection(std_mm2, sizeof(std_mm2), sa2, sizeof(sa2), &sa2_len, &p1_aes, &dh_group) == 0);
  assert(sa2_len == 40 && p1_aes == 0 && dh_group == 2);

  std_mm2[48] = 0x99;
  assert(extract_mm2_p1_selection(std_mm2, sizeof(std_mm2), sa2, sizeof(sa2), &sa2_len, &p1_aes, &dh_group) == -1);

  int fd1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  assert(fd1 >= 0);
  ike_disable_ipv4_pmtud(fd1);
  ike_try_bind_local_port(fd1, 0);

  struct sockaddr_storage lss;
  socklen_t lsl = sizeof(lss);
  assert(getsockname(fd1, (struct sockaddr *)&lss, &lsl) == 0);
  assert(lss.ss_family == AF_INET);
  uint16_t bound_port = ntohs(((struct sockaddr_in *)&lss)->sin_port);
  assert(bound_port != 0);

  int fd2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  assert(fd2 >= 0);
  ike_try_bind_local_port(fd2, bound_port);
  close(fd2);
  close(fd1);

  struct sockaddr_storage resolved;
  socklen_t resolved_len = sizeof(resolved);
  assert(resolve_udp("127.0.0.1", IKE_PORT, &resolved, &resolved_len) == 0);
  assert(resolved.ss_family == AF_INET);
  assert(ntohs(((struct sockaddr_in *)&resolved)->sin_port) == IKE_PORT);

  struct sockaddr_storage resolved_list[4];
  socklen_t resolved_lens[4] = {0};
  size_t resolved_count = 0u;
  assert(resolve_udp_candidates("127.0.0.1", IKE_PORT, resolved_list, resolved_lens, 4u, &resolved_count) == 0);
  assert(resolved_count == 1u);

  int open_err = 0;
  int fd_open = ike_open_udp_socket(&resolved, resolved_len, 0u, 1, "test-loopback", &open_err);
  assert(fd_open >= 0 && open_err == 0);
  int so_err = -1;
  socklen_t so_len = (socklen_t)sizeof(so_err);
  assert(getsockopt(fd_open, SOL_SOCKET, SO_ERROR, &so_err, &so_len) == 0);
  assert(so_err == 0);
  close(fd_open);

  /* Oversized ciphertext must fail without writing past output capacity. */
  uint8_t oversized_ct[272] = {0};
  uint8_t dec_buf[1024];
  size_t dec_out_len = 0;
  uint8_t dec_iv_out[16];
  memset(dec_buf, 0xA5, sizeof(dec_buf));
  assert(isakmp_aes128_decrypt(key, iv, oversized_ct, sizeof(oversized_ct), dec_buf, 256u, &dec_out_len, dec_iv_out) !=
         0);
  assert(dec_buf[256] == 0xA5);
  memset(dec_buf, 0xA5, sizeof(dec_buf));
  assert(isakmp_3des_decrypt(key, iv, oversized_ct, 264u, dec_buf, 256u, &dec_out_len, dec_iv_out) != 0);
  assert(dec_buf[256] == 0xA5);

  /* ESP keymat derivation must succeed with debug keymat logging disabled by default. */
  esp_keys_t esp_out;
  memset(&esp_out, 0, sizeof(esp_out));
  uint8_t skd[20] = {1, 2, 3, 4};
  uint8_t ni[16] = {5}, nr[16] = {6};
  uint8_t ip_us[4] = {192, 0, 2, 1}, ip_peer[4] = {192, 0, 2, 2};
  assert(ike_install_esp_keymat(&esp_out, skd, sizeof(skd), 0x11223344u, 0x55667788u, ni, sizeof(ni), nr, sizeof(nr),
                                ESP_CIPHER_AES_CBC, 16u, ip_us, ip_peer) == 0);
#if defined(TUNNEL_FORGE_DEBUG_ESP_KEYMAT) && TUNNEL_FORGE_DEBUG_ESP_KEYMAT
#error "TUNNEL_FORGE_DEBUG_ESP_KEYMAT must stay disabled in default builds"
#endif

  /* Encrypted ISAKMP Delete emits NAT-T prefix + AES-CBC HASH|DELETE(ESP)|DELETE(ISAKMP), and safe no-ops work. */
  {
    ike_session_t ike_empty;
    memset(&ike_empty, 0, sizeof(ike_empty));
    ike_empty.esp_fd = -1;
    ikev1_send_delete(&ike_empty, NULL);

    int fd_tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    int fd_rx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert(fd_tx >= 0 && fd_rx >= 0);

    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind_addr.sin_port = htons(0);
    assert(bind(fd_tx, (const struct sockaddr *)&bind_addr, (socklen_t)sizeof(bind_addr)) == 0);
    assert(bind(fd_rx, (const struct sockaddr *)&bind_addr, (socklen_t)sizeof(bind_addr)) == 0);

    struct sockaddr_storage tx_addr;
    socklen_t tx_len = (socklen_t)sizeof(tx_addr);
    assert(getsockname(fd_tx, (struct sockaddr *)&tx_addr, &tx_len) == 0);

    struct sockaddr_storage peer_addr;
    socklen_t peer_len = (socklen_t)sizeof(peer_addr);
    assert(getsockname(fd_rx, (struct sockaddr *)&peer_addr, &peer_len) == 0);

    ike_session_t ike;
    memset(&ike, 0, sizeof(ike));
    for (size_t i = 0; i < 8u; i++) {
      ike.icookie[i] = (uint8_t)(0x10u + i);
      ike.rcookie[i] = (uint8_t)(0x20u + i);
    }
    memset(ike.skeyid_a, 0x33u, 20u);
    ike.skeyid_a_len = 20u;
    memset(ike.skeyid_e, 0x44u, 20u);
    ike.skeyid_e_len = 20u;
    memset(ike.iv_phase1, 0x55u, sizeof(ike.iv_phase1));
    ike.nat_t = 1;
    ike.p1_aes = 1;
    ike.esp_fd = fd_tx;
    memcpy(&ike.peer, &peer_addr, peer_len);
    ike.peer_len = peer_len;

    esp_keys_t esp_del;
    memset(&esp_del, 0, sizeof(esp_del));
    esp_del.spi_r = 0xdeadbeefu;

    ikev1_send_delete(&ike, &esp_del);

    struct pollfd rx_pfd = {.fd = fd_rx, .events = POLLIN};
    assert(poll(&rx_pfd, 1, 1000) == 1);
    uint8_t wire[512];
    ssize_t n = recv(fd_rx, wire, sizeof(wire), 0);
    assert(n > 4 + 28);
    assert(util_read_be32(wire) == 0u);
    const uint8_t *hdr = wire + 4;
    size_t hdr_len = (size_t)n - 4u;
    assert(hdr[16] == IKE_PT_HASH && hdr[18] == IKE_EXCH_INFO && (hdr[19] & IKE_FLAG_ENC) != 0u);
    assert(util_read_be32(hdr + 24) == hdr_len);
    uint32_t mid = util_read_be32(hdr + 20);
    assert(mid != 0u);

    uint8_t aeskey[16];
    uint8_t iv[16];
    uint8_t iv_out[16];
    derive_aes128_key(ike.skeyid_e, aeskey);
    qm_first_iv_aes(ike.iv_phase1, mid, iv);
    uint8_t plain[256];
    size_t plain_len = 0u;
    assert(isakmp_aes128_decrypt(aeskey, iv, hdr + 28, hdr_len - 28u, plain, sizeof(plain), &plain_len, iv_out) == 0);
    assert(plain_len >= 24u + 16u + 28u);
    assert(plain[0] == IKE_PT_DELETE && util_read_be16(plain + 2) == 24u);
    assert(plain[24] == IKE_PT_DELETE && util_read_be16(plain + 26) == 16u && plain[32] == 3u &&
           util_read_be32(plain + 36) == esp_del.spi_r);
    assert(plain[40] == IKE_PT_NONE && util_read_be16(plain + 42) == 28u && plain[48] == 1u &&
           memcmp(plain + 52, ike.icookie, 8u) == 0 && memcmp(plain + 60, ike.rcookie, 8u) == 0);

    uint8_t hash_in[4 + 44];
    util_write_be32(hash_in, mid);
    memcpy(hash_in + 4, plain + 24, 44u);
    uint8_t expected_hash[20];
    assert(prf_hmac_sha1(ike.skeyid_a, 20u, hash_in, sizeof(hash_in), expected_hash) == 0);
    assert(memcmp(plain + 4, expected_hash, 20u) == 0);

    /* Early NAT-T ESP packet (non-zero SPI) stops ike_qm3_finish_recv_loop without consuming the ESP packet. */
    const uint8_t fake_esp[16] = {0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 1};
    assert(sendto(fd_rx, fake_esp, sizeof(fake_esp), 0, (const struct sockaddr *)&tx_addr, tx_len) ==
           (ssize_t)sizeof(fake_esp));
    const uint8_t qm3_dummy[32] = {0};
    assert(ike_qm3_finish_recv_loop(fd_tx, (struct sockaddr *)&peer_addr, peer_len, qm3_dummy, sizeof(qm3_dummy), wire,
                                    sizeof(wire), 1, 1u, 1, aeskey, NULL, ike.iv_phase1, &ike, &esp_del, 0) == 0);
    uint8_t rx_after[64];
    ssize_t rn = recv(fd_tx, rx_after, sizeof(rx_after), MSG_DONTWAIT);
    assert(rn == (ssize_t)sizeof(fake_esp) && memcmp(rx_after, fake_esp, sizeof(fake_esp)) == 0);

    /* A fresh peer Quick Mode must remain queued for the shared control dispatcher. */
    uint8_t peer_qm[4 + 28 + 32] = {0};
    peer_qm[4 + 16] = IKE_PT_HASH;
    peer_qm[4 + 17] = 0x10;
    peer_qm[4 + 18] = IKE_EXCH_QUICK;
    peer_qm[4 + 19] = IKE_FLAG_ENC;
    util_write_be32(peer_qm + 4 + 20, 2u);
    util_write_be32(peer_qm + 4 + 24, sizeof(peer_qm) - 4u);
    assert(sendto(fd_rx, peer_qm, sizeof(peer_qm), 0, (const struct sockaddr *)&tx_addr, tx_len) ==
           (ssize_t)sizeof(peer_qm));
    assert(ike_qm3_finish_recv_loop(fd_tx, (struct sockaddr *)&peer_addr, peer_len, qm3_dummy, sizeof(qm3_dummy), wire,
                                    sizeof(wire), 1, 1u, 1, aeskey, NULL, ike.iv_phase1, &ike, &esp_del, 0) == 0);
    uint8_t queued_qm[sizeof(peer_qm)];
    rn = recv(fd_tx, queued_qm, sizeof(queued_qm), MSG_DONTWAIT);
    assert(rn == (ssize_t)sizeof(peer_qm) && memcmp(queued_qm, peer_qm, sizeof(peer_qm)) == 0);

    close(fd_tx);
    close(fd_rx);
  }
  return 0;
}
