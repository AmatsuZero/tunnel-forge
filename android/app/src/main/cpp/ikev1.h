#ifndef TUNNEL_FORGE_IKEV1_H
#define TUNNEL_FORGE_IKEV1_H

#include "esp_udp.h"

#include <stdint.h>
#include <sys/socket.h>

typedef enum {
  IKE_PEER_QM_EMPTY,
  IKE_PEER_QM_WAIT_HASH3,
  IKE_PEER_QM_WAIT_CONNECTED,
  IKE_PEER_QM_INSTALLED,
} ike_peer_qm_state_t;

typedef struct {
  ike_peer_qm_state_t state;
  int require_connected;
  int connected;
  uint32_t mid;
  long long started_ms;
  uint8_t ni[64], nr[16], iv[16];
  size_t ni_len;
  uint8_t request[2048], reply[2048];
  size_t request_len, reply_len;
  esp_keys_t keys;
} ike_peer_qm_t;

typedef struct ike_session {
  uint8_t icookie[8];
  uint8_t rcookie[8];
  /** Phase-1 PRF outputs (lengths follow negotiated transforms). */
  uint8_t skeyid[32];
  size_t skeyid_len;
  uint8_t skeyid_e[32];
  size_t skeyid_e_len;
  uint8_t skeyid_a[32];
  size_t skeyid_a_len;
  uint8_t skeyid_d[32];
  size_t skeyid_d_len;
  uint8_t iv_phase1[16];
  int nat_t;
  /** Phase 1 uses AES-128-CBC instead of 3DES (same MODP2048 DH). */
  int p1_aes;
  /** Connected UDP socket used for IKE then ESP (same fd after negotiation). */
  int esp_fd;
  struct sockaddr_storage peer;
  socklen_t peer_len;
  uint32_t initial_qm_mid;
  /** Client IPv4 authenticated in the initial QM2; zero when no matching L2TP selector pair was supplied. */
  uint8_t initial_qm_client_id[4];
  int peer_deleted;
  ike_peer_qm_t peer_qm;
  /** Bounded old inbound SA overlap; ownership is moved, never shallow-copied twice. */
  esp_keys_t old_esp;
  long long old_esp_until_ms;
  /** Refuse previously used Quick Mode IDs, even after the retransmit cache is replaced. */
  uint32_t peer_qm_history[64];
  size_t peer_qm_history_len;
} ike_session_t;

/**
 * Establishes transport for L2TP/UDP to @p server.
 * If @p psk is empty, skips IKE/IPsec and uses plaintext UDP.
 * Otherwise: IKEv1 Main Mode (PSK) with AES-128-CBC or 3DES phase-1 (MODP2048), Quick Mode ESP-UDP
 * (AES-128-CBC or 3DES-CBC / HMAC-SHA1-96). Without NAT-T, ESP+L2TP use UDP 1701 after IKE completes.
 * Returns 0 on success; fills @p esp with SPI/keys when IPsec is used.
 */
int ikev1_connect(const char *server, const char *psk, ike_session_t *ike, esp_keys_t *esp);

/**
 * Best-effort encrypted ISAKMP Informational Delete for active ESP and Phase-1 SAs.
 * No-op when cleartext L2TP is used or Phase-1 keying material/socket is unavailable.
 */
void ikev1_send_delete(ike_session_t *ike, const esp_keys_t *esp);

/** Shared UDP receive demux: 0=ESP/plaintext, 1=consumed IKE, 2=authenticated CONNECTED,
 * -1=authenticated active-SA teardown or control transport failure. */
int ikev1_handle_datagram(ike_session_t *ike, esp_keys_t *esp, const uint8_t *wire, size_t len);

/** Accept the previous inbound SA during a bounded rekey overlap. */
int ikev1_try_old_esp(ike_session_t *ike, const uint8_t *wire, size_t len, uint8_t *out, size_t *out_len);

/** Free control-plane keys and cached old/pending ESP contexts. Does not close the socket. */
void ikev1_cleanup(ike_session_t *ike);

#endif
