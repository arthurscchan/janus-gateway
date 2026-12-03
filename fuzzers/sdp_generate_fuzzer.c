#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include <glib.h>
#include "../src/debug.h"
#include "../src/sdp-utils.h"

int janus_log_level = LOG_NONE;
gboolean janus_log_timestamps = FALSE;
gboolean janus_log_colors = FALSE;
char *janus_log_global_prefix = NULL;
int lock_debug = 0;
int refcount_debug = 0;

/* This is to avoid linking with openSSL */
int RAND_bytes(uint8_t *key, int len) {
	return 0;
}

/* The input drives a fuzz-typed offer/answer exchange through the
 * janus_sdp generate/answer API (the write direction of the SDP
 * helpers, plus the codec/attribute helper API around it). The byte
 * offsets of all fuzz-driven properties are listed below, which makes
 * the seed corpus structured and the mutations typed (see the table
 * in fuzzers/corpora/sdp_generate_fuzzer/README). */
#define OFF_NAME 0
#define OFF_ADDR 16
#define OFF_TYPE 32
#define OFF_DIR 33
#define OFF_PT 34
#define OFF_CODEC 35
#define OFF_FMTP 51
#define OFF_EXT 67
#define OFF_EXTID 83
#define OFF_MID 84
#define OFF_MSIDS 100
#define OFF_MSIDT 116
#define OFF_VP9PROF 132
#define OFF_H264PROF 148
#define OFF_FLAGS1 164
#define OFF_OPUSRED 165
#define OFF_ENABLED2 166
#define OFF_DIR2 167
#define OFF_CODEC2 168
#define OFF_FMTP2 184
#define OFF_PT2 200
#define OFF_AFLAGS 201
#define OFF_ADIR 202
#define OFF_ACODEC 203
#define OFF_AFMTP 219
#define OFF_AEXTID 235
#define OFF_ATTRNAME 236
#define OFF_ATTRVAL 252
#define OFF_PTSEL 268
#define OFF_CODECSEL 269
#define OFF_POOLSEL 270
#define MIN_SIZE (OFF_POOLSEL + 1)

/* Copy a bounded, printable, NUL-terminated string out of the input */
static void fuzz_string(const uint8_t *data, size_t offset,
		char *out, size_t out_size) {
	size_t i = 0;
	for(i = 0; i < out_size - 1; i++)
		out[i] = (char)data[offset + i];
	out[out_size - 1] = '\0';
	for(i = 0; i < out_size - 1; i++) {
		if(out[i] == '\0' || out[i] == '\r' || out[i] == '\n')
			out[i] = ' ';
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if(size < MIN_SIZE)
		return 0;

	/* Strings must stay alive for the whole generate call: the OA
	 * EXTENSION helper only stores the pointers in temp tables */
	char name[17], addr[17], codec[17], fmtp[17], ext[17];
	char mid[17], msids[17], msidt[17], vp9prof[17], h264prof[17];
	char codec2[17], fmtp2[17], acodec[17], afmtp[17];
	char attrname[17], attrval[17];
	fuzz_string(data, OFF_NAME, name, sizeof(name));
	fuzz_string(data, OFF_ADDR, addr, sizeof(addr));
	fuzz_string(data, OFF_CODEC, codec, sizeof(codec));
	fuzz_string(data, OFF_FMTP, fmtp, sizeof(fmtp));
	fuzz_string(data, OFF_EXT, ext, sizeof(ext));
	fuzz_string(data, OFF_MID, mid, sizeof(mid));
	fuzz_string(data, OFF_MSIDS, msids, sizeof(msids));
	fuzz_string(data, OFF_MSIDT, msidt, sizeof(msidt));
	fuzz_string(data, OFF_VP9PROF, vp9prof, sizeof(vp9prof));
	fuzz_string(data, OFF_H264PROF, h264prof, sizeof(h264prof));
	fuzz_string(data, OFF_CODEC2, codec2, sizeof(codec2));
	fuzz_string(data, OFF_FMTP2, fmtp2, sizeof(fmtp2));
	fuzz_string(data, OFF_ACODEC, acodec, sizeof(acodec));
	fuzz_string(data, OFF_AFMTP, afmtp, sizeof(afmtp));
	fuzz_string(data, OFF_ATTRNAME, attrname, sizeof(attrname));
	fuzz_string(data, OFF_ATTRVAL, attrval, sizeof(attrval));

	static const char *codecs[] = { "opus", "multiopus", "pcmu", "pcma",
		"g722", "l16", "vp8", "vp9", "h264", "h265", "av1", "red" };
	static const char *exturis[] = {
		"urn:ietf:params:rtp-hdrext:sdes:mid",
		"urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id",
		"urn:ietf:params:rtp-hdrext:ssrc-audio-level",
		"http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time",
		"https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension" };
	int extid = (int)(data[OFF_EXTID] % 14) + 1;
	int extid2 = (extid >= 7) ? extid - 6 : extid + 6;
	int aextid = (int)(data[OFF_AEXTID] % 14) + 1;
	int pt = 96 + (int)(data[OFF_PT] % 32);
	int pt2 = 96 + (int)(data[OFF_PT2] % 32);
	int apsel = (int)(data[OFF_PTSEL] % 32);
	int opusred_pt = 100 + (int)(data[OFF_OPUSRED] % 20);
	janus_sdp_mdirection mdir = (janus_sdp_mdirection)(data[OFF_DIR] % 5);
	janus_sdp_mdirection mdir2 = (janus_sdp_mdirection)(data[OFF_DIR2] % 5);
	janus_sdp_mdirection adir = (janus_sdp_mdirection)(data[OFF_ADIR] % 5);
	const char *poolcodec =
		codecs[data[OFF_POOLSEL] % (sizeof(codecs) / sizeof(*codecs))];
	const char *exturi =
		exturis[data[OFF_EXT] % (sizeof(exturis) / sizeof(*exturis))];

	/* Offer: first section is audio and carries the fuzz-typed RTP
	 * header extensions; a second fuzz-typed m-line section follows so
	 * the extension tables are handed over and freed by the API (they
	 * are only released when a following OA_MLINE property is
	 * processed -- a known upstream leak otherwise, see the report) */
	janus_sdp_mtype mtype = (data[OFF_TYPE] % 3 == 0) ? JANUS_SDP_AUDIO :
		((data[OFF_TYPE] % 3 == 1) ? JANUS_SDP_VIDEO : JANUS_SDP_APPLICATION);
	janus_sdp *offer = janus_sdp_generate_offer(name, addr,
		JANUS_SDP_OA_MLINE, JANUS_SDP_AUDIO,
		JANUS_SDP_OA_PT, pt,
		JANUS_SDP_OA_DIRECTION, mdir,
		JANUS_SDP_OA_CODEC, (data[OFF_CODEC] & 1) ? codec : poolcodec,
		JANUS_SDP_OA_FMTP, fmtp,
		JANUS_SDP_OA_MID, mid,
		JANUS_SDP_OA_MSID, msids, msidt,
		JANUS_SDP_OA_AUDIO_DTMF, (int)(data[OFF_FLAGS1] & 1),
		JANUS_SDP_OA_OPUSRED_PT, opusred_pt,
		JANUS_SDP_OA_EXTENSION, exturi, extid,
		JANUS_SDP_OA_EXTENSION, ext, extid2,
		JANUS_SDP_OA_MLINE, mtype,
		JANUS_SDP_OA_PT, pt2,
		JANUS_SDP_OA_DIRECTION, mdir2,
		JANUS_SDP_OA_CODEC, (data[OFF_CODEC2] & 1) ? codec2 : poolcodec,
		JANUS_SDP_OA_FMTP, fmtp2,
		JANUS_SDP_OA_VP9_PROFILE, vp9prof,
		JANUS_SDP_OA_H264_PROFILE, h264prof,
		JANUS_SDP_OA_VIDEO_RTCPFB_DEFAULTS, (int)((data[OFF_ENABLED2] >> 1) & 1),
		JANUS_SDP_OA_DONE);
	if(offer == NULL)
		return 0;

	/* Second m-line: video with profile strings and opus/RED payload */
	if(janus_sdp_generate_offer_mline(offer,
			JANUS_SDP_OA_MLINE, JANUS_SDP_VIDEO,
			JANUS_SDP_OA_ENABLED, (int)(data[OFF_ENABLED2] & 1),
			JANUS_SDP_OA_PT, pt2,
			JANUS_SDP_OA_DIRECTION, mdir2,
			JANUS_SDP_OA_CODEC, (data[OFF_CODEC2] & 1) ? codec2 : poolcodec,
			JANUS_SDP_OA_FMTP, fmtp2,
			JANUS_SDP_OA_VP9_PROFILE, vp9prof,
			JANUS_SDP_OA_H264_PROFILE, h264prof,
			JANUS_SDP_OA_OPUSRED_PT, opusred_pt,
			JANUS_SDP_OA_VIDEO_RTCPFB_DEFAULTS, (int)((data[OFF_ENABLED2] >> 1) & 1),
			JANUS_SDP_OA_DONE) < 0) {
		janus_sdp_destroy(offer);
		return 0;
	}

	/* Third m-line: application/data, with the legacy profile flag */
	if(janus_sdp_generate_offer_mline(offer,
			JANUS_SDP_OA_MLINE, JANUS_SDP_APPLICATION,
			JANUS_SDP_OA_DATA_LEGACY, (int)((data[OFF_ENABLED2] >> 2) & 1),
			JANUS_SDP_OA_DONE) < 0) {
		janus_sdp_destroy(offer);
		return 0;
	}

	/* Exercise the m-line helpers on the generated offer */
	janus_sdp_mline *m = janus_sdp_mline_find(offer, mtype);
	(void)janus_sdp_mline_find(offer, JANUS_SDP_VIDEO);
	(void)janus_sdp_mline_find_by_index(offer, (int)(data[OFF_CODECSEL] % 3));
	(void)janus_sdp_mline_find_by_index(offer, -1);
	(void)janus_sdp_mline_find_by_index(offer, 42);
	(void)janus_sdp_oa_type_str((janus_sdp_oa_type)data[OFF_AFLAGS]);
	(void)janus_sdp_parse_mtype((data[OFF_POOLSEL] & 1) ? "audio" : "bogus");
	(void)janus_sdp_parse_mdirection((data[OFF_POOLSEL] & 2) ? "sendrecv" : "bogus");
	(void)janus_sdp_match_preferred_codec(mtype, (data[OFF_POOLSEL] & 4) ? codec : poolcodec);
	for(int i = JANUS_SDP_AUDIO; i <= JANUS_SDP_OTHER; i++)
		(void)janus_sdp_mtype_str((janus_sdp_mtype)i);
	for(int i = JANUS_SDP_DEFAULT; i <= JANUS_SDP_INACTIVE; i++)
		(void)janus_sdp_mdirection_str((janus_sdp_mdirection)i);
	for(int i = JANUS_SDP_OA_DONE; i <= JANUS_SDP_OA_DATA_LEGACY; i++)
		(void)janus_sdp_oa_type_str((janus_sdp_oa_type)i);

	/* Automatic answer from the whole offer */
	janus_sdp *answer = janus_sdp_generate_answer(offer);
	/* Manual answer m-line for the first offered one, with overrides */
	janus_sdp *answer2 = janus_sdp_generate_answer(offer);
	if(answer2 != NULL && m != NULL) {
		janus_sdp_generate_answer_mline(offer, answer2, m,
			JANUS_SDP_OA_MLINE, m->type,
			JANUS_SDP_OA_ENABLED, (int)(data[OFF_AFLAGS] & 1),
			JANUS_SDP_OA_DIRECTION, adir,
			JANUS_SDP_OA_CODEC, (data[OFF_ACODEC] & 1) ? acodec : poolcodec,
			JANUS_SDP_OA_FMTP, afmtp,
			JANUS_SDP_OA_MSID, msids, msidt,
			JANUS_SDP_OA_VP9_PROFILE, vp9prof,
			JANUS_SDP_OA_H264_PROFILE, h264prof,
			JANUS_SDP_OA_AUDIO_DTMF, (int)((data[OFF_AFLAGS] >> 1) & 1),
			JANUS_SDP_OA_VIDEO_RTCPFB_DEFAULTS, (int)((data[OFF_AFLAGS] >> 2) & 1),
			JANUS_SDP_OA_ACCEPT_EXTMAP, exturi, aextid,
			JANUS_SDP_OA_ACCEPT_EXTMAP, ext, aextid,
			JANUS_SDP_OA_ACCEPT_OPUSRED, (int)((data[OFF_AFLAGS] >> 3) & 1),
			JANUS_SDP_OA_DONE);
	}

	/* Write the offer and the answers, and re-parse the offer text:
	 * full parse→generate→write→parse round-trip */
	char *offer_text = janus_sdp_write(offer);
	char *answer_text = (answer != NULL) ? janus_sdp_write(answer) : NULL;
	char *answer2_text = (answer2 != NULL) ? janus_sdp_write(answer2) : NULL;
	janus_sdp_destroy(answer);
	janus_sdp_destroy(answer2);

	/* Codec/attribute helper API, on a re-parsed offer */
	if(offer_text != NULL) {
		char err[512];
		janus_sdp *parsed = janus_sdp_parse(offer_text, err, sizeof(err));
		if(parsed != NULL) {
			int idx = (int)(data[OFF_CODECSEL] % 3);
			janus_sdp_mline *pm = janus_sdp_mline_find(parsed, mtype);
			const char *codec_out = NULL;
			(void)janus_sdp_get_codec_pt(parsed, idx, poolcodec);
			(void)janus_sdp_get_codec_pt_full(parsed, idx, poolcodec, afmtp);
			(void)janus_sdp_get_codec_name(parsed, idx, pt);
			(void)janus_sdp_get_fmtp(parsed, idx, pt);
			(void)janus_sdp_get_opusred_pt(parsed, idx);
			janus_sdp_find_preferred_codec(parsed, mtype, idx, &codec_out);
			janus_sdp_find_first_codec(parsed, mtype, idx, &codec_out);
			(void)janus_sdp_remove_payload_type(parsed, idx, 96 + apsel);
			(void)janus_sdp_mline_remove(parsed, JANUS_SDP_VIDEO);
			janus_sdp_attribute *a = janus_sdp_attribute_create(
				attrname, "%s", attrval);
			if(a != NULL) {
				if(pm != NULL)
					janus_sdp_attribute_add_to_mline(pm, a);
				else
					janus_sdp_attribute_destroy(a);
			}
			janus_sdp_destroy(parsed);
		}
	}

	/* String-only helpers */
	(void)janus_sdp_get_rtpmap_codec(acodec);
	(void)janus_sdp_get_codec_rtpmap(poolcodec);
	char *profile = janus_sdp_get_video_profile(
		(data[OFF_AFLAGS] & 4) ? JANUS_VIDEOCODEC_H264 : JANUS_VIDEOCODEC_VP9,
		afmtp);
	g_free(profile);
	profile = janus_sdp_get_video_profile(JANUS_VIDEOCODEC_VP9, "profile-id=0");
	g_free(profile);

	/* Free resources */
	g_free(offer_text);
	g_free(answer_text);
	g_free(answer2_text);
	janus_sdp_destroy(offer);

	return 0;
}
