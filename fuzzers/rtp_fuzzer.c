#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

#include <glib.h>
#include "../src/debug.h"
#include "../src/utils.h"
#include "../src/rtp.h"

int janus_log_level = LOG_NONE;
gboolean janus_log_timestamps = FALSE;
gboolean janus_log_colors = FALSE;
char *janus_log_global_prefix = NULL;
int lock_debug = 0;

/* This is to avoid linking with openSSL */
int RAND_bytes(uint8_t *key, int len) {
	return 0;
}

/* Clone libsrtp srtp_validate_rtp_header */
#define octets_in_rtp_header 12
#define uint32s_in_rtp_header 3
#define octets_in_rtp_extn_hdr 4

static int srtp_validate_rtp_header(char *data, int pkt_octet_len) {
    if (pkt_octet_len < octets_in_rtp_header)
        return -1;

    janus_rtp_header *hdr = (janus_rtp_header *)data;

    /* Check RTP header length */
    int rtp_header_len = octets_in_rtp_header + 4 * hdr->csrccount;
    if (hdr->extension == 1)
        rtp_header_len += octets_in_rtp_extn_hdr;

    if (pkt_octet_len < rtp_header_len)
        return -1;

    /* Verifing profile length. */
    if (hdr->extension == 1) {
    	janus_rtp_header_extension *xtn_hdr =
            (janus_rtp_header_extension *)((uint32_t *)hdr + uint32s_in_rtp_header +
                                hdr->csrccount);
        int profile_len = ntohs(xtn_hdr->length);
        rtp_header_len += profile_len * 4;
        /* profile length counts the number of 32-bit words */
        if (pkt_octet_len < rtp_header_len)
            return -1;
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	/* Sanity Checks */
	/* Rather than dropping oversized packets outright, process them too:
	 * the RTP helpers only ever parse within the buffer bounds, so there's
	 * no reason to starve the parsers when corpora include larger frames
	 * (e.g., after corpus cross-pollination). The cap only exists to keep
	 * the stack allocations below bounded. */
	if (size > 262144) return 0;
	/* libnice checks that a packet length is positive */
	if (size <= 0) return 0;
	/* Janus checks for a minimum packet length
	 * and the RTP header type value */
	if (!janus_is_rtp((char *)data, size)) return 0;

	/* Do same checks that libsrtp does: plain RTP (e.g., relayed by
	 * plugins) doesn't go through libsrtp, so the RTP helpers must
	 * reject on their own the headers that libsrtp would reject (we
	 * work on a copy, as replacing an extension ID writes to the packet) */
	if (srtp_validate_rtp_header((char *)data, size) < 0) {
		char copy_packet[size];
		memcpy(copy_packet, data, size);
		if (janus_rtp_payload(copy_packet, size, NULL) != NULL)
			abort();
		if (janus_rtp_header_extension_replace_id(copy_packet, size, 1, 2) == 0)
			abort();
		return 0;
	}

	/* RTP extensions parsers */
	char sdes_item[16];
	janus_rtp_header_extension_parse_rid((char *)data, size, 1, sdes_item, sizeof(sdes_item));
	janus_rtp_header_extension_parse_mid((char *)data, size, 1, sdes_item, sizeof(sdes_item));
	guint16 transport_seq_num;
	gboolean c, f, r1, r0;
	uint8_t dd[256];
	int sizedd = sizeof(dd);
	janus_rtp_header_extension_parse_audio_level((char *)data, size, 1, NULL, NULL);
	janus_rtp_header_extension_parse_playout_delay((char *)data, size, 1, NULL, NULL);
	janus_rtp_header_extension_parse_transport_wide_cc((char *)data, size, 1, &transport_seq_num);
	janus_rtp_header_extension_parse_abs_send_time((char *)data, size, 1, NULL);
	janus_rtp_header_extension_parse_abs_capture_time((char *)data, size, 1, NULL);
	janus_rtp_header_extension_parse_video_orientation((char * )data, size, 1, &c, &f, &r1, &r0);
	janus_rtp_header_extension_parse_dependency_desc((char *)data, size, 1, (uint8_t *)&dd, &sizedd);
	janus_rtp_header_extension_parse_video_layers_allocation((char *)data, size, 1, NULL, NULL);

	/* AV1 SVC targets */
	if (sizedd > 0) {
		uint8_t template = 0, ebit = 0;
		janus_av1_svc_context av1_context = { 0 };
		janus_av1_svc_context_process_dd(&av1_context, dd, sizedd, &template, &ebit);
		janus_av1_svc_context_reset(&av1_context);
	}

	/* Extract codec payload */
	int plen = 0;
	char *payload = janus_rtp_payload((char *)data, size, &plen);
	if (!payload) return 0;
	/* Make a copy of payload */
	char copy_payload[plen];
	memcpy(copy_payload, payload, plen);

	/* H.264 targets */
	janus_h264_is_keyframe(payload, plen);

	/* VP8 targets */
	gboolean m = FALSE;
	uint16_t picid = 0;
	uint8_t tlzi = 0, tid = 0, ybit = 0, keyidx = 0;
	janus_vp8_simulcast_context vp8_context;
	memset(&vp8_context, 0, sizeof(janus_vp8_simulcast_context));
	janus_vp8_is_keyframe(payload, plen);
	janus_vp8_parse_descriptor(payload, plen, &m, &picid, &tlzi, &tid, &ybit, &keyidx);
	janus_vp8_simulcast_descriptor_update(copy_payload, plen, &vp8_context, TRUE);

	/* VP9 targets */
	int found = 0;
	janus_vp9_svc_info info;
	janus_vp9_is_keyframe(payload, plen);
	janus_vp9_parse_svc(payload, plen, &found, &info);

	/* VP9 SVC context: plugins take the targets from the API, which only
	 * checks they're not negative, so the spatial layer must stay in range */
	janus_rtp_svc_context svc_context;
	memset(&svc_context, 0, sizeof(janus_rtp_svc_context));
	janus_rtp_svc_context_reset(&svc_context);
	svc_context.spatial_target = 1000;
	char copy_packet[size];
	memcpy(copy_packet, data, size);
	janus_rtp_svc_context_process_rtp(&svc_context, copy_packet, size, NULL, 0,
		JANUS_VIDEOCODEC_VP9, NULL, NULL);
	if(svc_context.spatial > 2)
		abort();
	janus_rtp_svc_context_reset(&svc_context);

	/* RED blocks (RFC 2198): parse the payload, repack it, and rewrite
	 * the payload types, all on copies (parse borrows pointers into the
	 * buffer it parses, so both parse and pack work on the same copy) */
	if (plen > 0) {
		GList *red_blocks = janus_red_parse_blocks(copy_payload, plen);
		if (red_blocks != NULL) {
			char red_buffer[plen];
			memcpy(red_buffer, copy_payload, plen);
			janus_red_pack_blocks(red_buffer, plen, red_blocks);
			janus_red_replace_block_pt(red_buffer, plen, (int)(data[0] & 0x7f));
			g_list_free_full(red_blocks, (GDestroyNotify)g_free);
		}
	}

	/* RTP extensions helpers (codec tables and extension URIs are pure
	 * lookups driven by attacker-influenceable strings/IDs) */
	const char *codec_names[] = { "opus", "multiopus", "pcmu", "pcma", "g722",
		"l16", "vp8", "vp9", "h264", "h265", "av1", "rtx", "red" };
	for (int i = 0; i < (int)(sizeof(codec_names) / sizeof(codec_names[0])); i++) {
		janus_audiocodec_from_name(codec_names[i]);
		janus_videocodec_from_name(codec_names[i]);
		janus_rtp_extension_id(codec_names[i]);
	}
	for (int i = JANUS_AUDIOCODEC_OPUS; i <= JANUS_AUDIOCODEC_L16_16K; i++) {
		janus_audiocodec ac = (janus_audiocodec)i;
		janus_audiocodec_name(ac);
		janus_audiocodec_pt(ac);
	}
	for (int i = JANUS_VIDEOCODEC_NONE; i <= JANUS_VIDEOCODEC_H265; i++) {
		janus_videocodec vc = (janus_videocodec)i;
		janus_videocodec_name(vc);
		janus_videocodec_pt(vc);
	}
	/* extmap: <id> <uri> lookup on a fuzzed SDP fragment */
	if (size > 2) {
		size_t slen = size / 2;
		if (slen > 512)
			slen = 512;
		char *sdp_fragment = (char *)g_malloc(slen + 1);
		memcpy(sdp_fragment, data, slen);
		sdp_fragment[slen] = '\0';
		janus_rtp_header_extension_get_from_id(sdp_fragment, (int)(data[size - 1] % 16));
		g_free(sdp_fragment);
	}

	/* Round-trip the extension write helpers: set the values on a
	 * synthetic packet with a single two-word extension, then parse
	 * them back. The extension ID is fuzz-driven. */
	int ext_id = (int)(data[0] % 15) + 1;
	uint8_t rtp_ext[24];
	memset(rtp_ext, 0, sizeof(rtp_ext));
	rtp_ext[0] = 0x90;		/* v=2, no padding, no CC, extension=1 */
	rtp_ext[1] = 100;		/* payload type */
	rtp_ext[2] = 0x11; rtp_ext[3] = 0x22;	/* sequence number */
	rtp_ext[4] = 0x33; rtp_ext[5] = 0x44; rtp_ext[6] = 0x55; rtp_ext[7] = 0x66;	/* timestamp */
	rtp_ext[8] = 0xde; rtp_ext[9] = 0xad; rtp_ext[10] = 0xbe; rtp_ext[11] = 0xef;	/* SSRC */
	rtp_ext[12] = 0x10; rtp_ext[13] = 0x00;	/* extension profile (one-byte hdrs unused) */
	rtp_ext[14] = 0x00; rtp_ext[15] = 0x02;	/* 2 x 32-bit words of extension data */
	uint32_t abs_send = ((uint32_t)data[0] << 24) | ((uint32_t)data[size/3] << 16) |
		((uint32_t)data[size/2] << 8) | (uint32_t)data[size-1];
	uint64_t abs_capture = ((uint64_t)abs_send << 24) ^ ((uint64_t)data[size-1] << 40) ^ 0x0102030405060708ull;
	uint16_t twcc_seq = (uint16_t)(((uint16_t)data[0] << 8) | (uint16_t)data[size-1]);
	janus_rtp_header_extension_set_abs_send_time((char *)rtp_ext, sizeof(rtp_ext), ext_id, abs_send);
	janus_rtp_header_extension_set_abs_capture_time((char *)rtp_ext, sizeof(rtp_ext), ext_id, abs_capture);
	janus_rtp_header_extension_set_transport_wide_cc((char *)rtp_ext, sizeof(rtp_ext), ext_id, twcc_seq);
	janus_rtp_header_extension_parse_abs_send_time((char *)rtp_ext, sizeof(rtp_ext), ext_id, NULL);
	janus_rtp_header_extension_parse_abs_capture_time((char *)rtp_ext, sizeof(rtp_ext), ext_id, NULL);
	janus_rtp_header_extension_parse_transport_wide_cc((char *)rtp_ext, sizeof(rtp_ext), ext_id, NULL);
	janus_rtp_header_extension_replace_id((char *)rtp_ext, sizeof(rtp_ext), ext_id, ext_id == 1 ? 2 : 1);

	/* Stateful sequence: the switching context helpers (header update,
	 * audio/video skew compensation) run on every relayed packet in the
	 * plugins, driven by a stream of attacker-controlled RTP packets.
	 * Chunk the input into a short packet sequence and run it through
	 * the same state machines. */
	janus_rtp_switching_context skew_ctx;
	memset(&skew_ctx, 0, sizeof(janus_rtp_switching_context));
	janus_rtp_switching_context_reset(&skew_ctx);
	gint64 now = 1000;
	size_t offset = 0;
	int pkt_index = 0;
	while (offset + 12 <= size && pkt_index < 8) {
		size_t pkt_len = size - offset;
		if (pkt_len > 1472)
			pkt_len = 1472;
		if (janus_is_rtp((char *)data + offset, (int)pkt_len)) {
			char seq_pkt[1472];
			memcpy(seq_pkt, data + offset, pkt_len);
			janus_rtp_header *rtp = (janus_rtp_header *)seq_pkt;
			janus_rtp_header_update(rtp, &skew_ctx, pkt_index % 2 == 1, 3000);
			if (pkt_index % 2 == 1)
				janus_rtp_skew_compensate_audio(rtp, &skew_ctx, now);
			else
				janus_rtp_skew_compensate_video(rtp, &skew_ctx, now);
		}
		/* Advance the clock pseudo-randomly (bounded to +/-250ms) so the
		 * skew detection thresholds get crossed sometimes */
		now += 20000 + (gint64)(data[pkt_index % size] & 0x7f) * 1000;
		offset += pkt_len;
		pkt_index++;
	}

	/* Simulcasting context: prepare from a fuzz-typed JSON object (with
	 * the same constraints the core enforces when building it from the
	 * SDP: at most 3 rids), then run the packet sequence through the
	 * simulcasting context, like the plugins do on the relay path */
	janus_rtp_simulcasting_context sim_ctx;
	memset(&sim_ctx, 0, sizeof(janus_rtp_simulcasting_context));
	janus_rtp_simulcasting_context_reset(&sim_ctx);
	janus_rtp_switching_context sim_switch_ctx;
	memset(&sim_switch_ctx, 0, sizeof(janus_rtp_switching_context));
	janus_rtp_switching_context_reset(&sim_switch_ctx);
	uint32_t sim_ssrcs[3] = {0, 0, 0};
	char *sim_rids[3] = {NULL, NULL, NULL};
	if (size >= 4) {
		json_t *sim_json = json_object();
		if (data[0] & 0x01) {
			/* rid-based simulcasting */
			json_t *rids = json_array();
			int rids_count = (data[1] >> 1) & 0x03;
			for (int i = 0; i < rids_count; i++) {
				char rid[9];
				size_t rid_len = (size_t)((data[(i * 3) % size] & 0x07) + 1);
				for (size_t c = 0; c < rid_len; c++)
					rid[c] = (char)('a' + (data[(i * 7 + c) % size] & 0x0f));
				rid[rid_len] = '\0';
				json_array_append_new(rids, json_string(rid));
			}
			json_object_set_new(sim_json, "rids", rids);
			json_object_set_new(sim_json, "rid-ext", json_integer((int)(data[2] % 16)));
		} else {
			/* SSRC-based simulcasting */
			json_t *ssrcs = json_array();
			int ssrcs_count = (data[1] >> 1) & 0x03;
			for (int i = 0; i < ssrcs_count; i++) {
				uint32_t ssrc = ((uint32_t)data[i % size] << 24) |
					((uint32_t)data[(i + 1) % size] << 16) |
					((uint32_t)data[(i + 2) % size] << 8) |
					(uint32_t)data[(i + 3) % size];
				json_array_append_new(ssrcs, json_integer((json_int_t)ssrc));
			}
			json_object_set_new(sim_json, "ssrcs", ssrcs);
		}
		janus_rtp_simulcasting_prepare(sim_json, &sim_ctx.rid_ext_id, sim_ssrcs, sim_rids);
		json_decref(sim_json);
	}
	janus_videocodec sim_vcodec = (janus_videocodec)((data[0] >> 4) % 6);
	offset = 0;
	pkt_index = 0;
	while (offset + 12 <= size && pkt_index < 4) {
		size_t pkt_len = size - offset;
		if (pkt_len > 1472)
			pkt_len = 1472;
		if (janus_is_rtp((char *)data + offset, (int)pkt_len)) {
			char sim_pkt[1472];
			memcpy(sim_pkt, data + offset, pkt_len);
			janus_rtp_simulcasting_context_process_rtp(&sim_ctx,
				sim_pkt, (int)pkt_len, dd, sizedd, sim_ssrcs, sim_rids,
				sim_vcodec, &sim_switch_ctx, NULL);
		}
		offset += pkt_len;
		pkt_index++;
	}
	janus_rtp_simulcasting_cleanup(&sim_ctx.rid_ext_id, sim_ssrcs, sim_rids, NULL);

	/* Free resources */

	return 0;
}
