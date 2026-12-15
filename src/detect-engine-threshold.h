/* Copyright (C) 2007-2021 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

/**
 * \file
 *
 *  \author Breno Silva <breno.silva@gmail.com>
 *  \author Victor Julien <victor@inliniac.net>
 */

#ifndef SURICATA_DETECT_ENGINE_THRESHOLD_H
#define SURICATA_DETECT_ENGINE_THRESHOLD_H

#include "detect.h"
#include "detect-threshold.h"

void ThresholdInit(void);
void ThresholdRegisterGlobalCounters(void);
void ThresholdDestroy(void);

uint32_t ThresholdsExpire(const SCTime_t ts);

/** Number of alerts a limit threshold suppressed in one period, for logging. */
typedef struct SCThresholdSuppressed_ {
    uint32_t sid;
    uint32_t gid;
    uint32_t rev;
    uint32_t tenant_id;
    uint32_t count; /**< number of suppressed alerts */
    uint32_t track; /**< TRACK_* value of the threshold */
    SCTime_t since; /**< start of the period */
    Address addr;   /**< by_src, by_dst: tracked address. by_both: the lowest */
    Address addr2;  /**< by_both: the highest address */
} SCThresholdSuppressed;

bool SCThresholdSuppressedEnable(void);
void SCThresholdSuppressedDisable(void);
bool SCThresholdSuppressedPending(void);
bool SCThresholdSuppressedGet(SCThresholdSuppressed *sup);
void SCThresholdSuppressedFlush(void);

const DetectThresholdData *SigGetThresholdTypeIter(
        const Signature *, const SigMatchData **, int list);
int PacketAlertThreshold(const DetectEngineCtx *, DetectEngineThreadCtx *,
        const DetectThresholdData *, Packet *, const Signature *, PacketAlert *);

void ThresholdListFree(void *ptr);

int ThresholdCacheThreadInit(DetectEngineThreadCtx *);

void FlowThresholdVarFree(void *ptr);

#endif /* SURICATA_DETECT_ENGINE_THRESHOLD_H */
