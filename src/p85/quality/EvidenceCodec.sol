// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {QualityEvidence, QualityRow, InvalidEvidence, Seat, PolicySpec} from "./QualityTypes.sol";
import {Service} from "./Service.sol";

/// @notice Stateless conformance decoder for the host's two native statistical
/// records. The selector consumes the typed current evidence only. Signer,
/// tree, issuance and assignment-preimage authentication belong to the host.
library EvidenceCodec {
    uint256 private constant HEADER = 70;
    uint256 private constant ROW = 18;
    uint256 private constant MIN_SUMMARY = HEADER + 4 * ROW;
    // An array head, seven counters and the head of the summary.
    uint256 private constant MIN_RECORD = 1 + 7 * 1 + 2 + MIN_SUMMARY;
    uint256 private constant MAX_RECORD = 1 + 7 * 9 + 3 + HEADER + 16 * ROW;

    struct Scope {
        uint64 rootEpoch;
        uint64 shardEpoch;
        uint64 observationRound;
        bytes32 assignmentDigest;
        PolicySpec policy;
        Seat[] seats;
    }

    /// @dev Major 0 for each counter, major 2 for the summary. Shortest heads
    /// and fixed arity give a unique encoding of every accepted record.
    function _uint(bytes calldata data, uint256 offset, uint8 major)
        private
        pure
        returns (uint256 value, uint256 end)
    {
        if (offset >= data.length) revert InvalidEvidence();
        uint8 h = uint8(data[offset]);
        if (h >> 5 != major) revert InvalidEvidence();
        uint256 tag = h & 31;
        if (tag < 24) return (tag, offset + 1);
        if (tag > 27) revert InvalidEvidence();
        uint256 width = 1 << (tag - 24);
        end = offset + 1 + width;
        if (end > data.length) revert InvalidEvidence();
        for (uint256 i = offset + 1; i < end; ++i) {
            value = value * 256 + uint8(data[i]);
        }
        if (value < (width == 1 ? 24 : 1 << (4 * width))) revert InvalidEvidence();
    }

    function _u16(bytes calldata b, uint256 i) private pure returns (uint16) {
        return uint16(bytes2(b[i:i + 2]));
    }

    function _u64(bytes calldata b, uint256 i) private pure returns (uint64) {
        return uint64(bytes8(b[i:i + 8]));
    }

    function record(bytes calldata data, Scope memory scope)
        internal
        pure
        returns (QualityEvidence memory e)
    {
        if (data.length < MIN_RECORD || data.length > MAX_RECORD || data[0] != 0x88) {
            revert InvalidEvidence();
        }
        uint256 offset = 1;
        for (uint256 i = 0; i < 7; ++i) {
            (, offset) = _uint(data, offset, 0);
        }
        uint256 size;
        (size, offset) = _uint(data, offset, 2);
        if (size < MIN_SUMMARY || offset + size != data.length) revert InvalidEvidence();
        bytes calldata b = data[offset:];
        e.profile = uint8(b[0]);
        e.rootEpoch = _u64(b, 1);
        e.shardEpoch = _u64(b, 9);
        e.observationRound = _u64(b, 17);
        e.assignmentDigest = bytes32(b[25:57]);
        e.n = uint8(b[57]);
        e.samples = _u16(b, 58);
        e.collectorWeight = _u64(b, 60);
        e.counted = _u16(b, 68);
        if (
            e.n < 4 || e.n > 16 || size != HEADER + ROW * uint256(e.n)
                || e.rootEpoch != scope.rootEpoch || e.shardEpoch != scope.shardEpoch
                || e.observationRound != scope.observationRound
                || e.assignmentDigest != scope.assignmentDigest
        ) revert InvalidEvidence();
        e.rows = new QualityRow[](e.n);
        for (uint256 i = 0; i < e.n; ++i) {
            uint256 k = HEADER + ROW * i;
            e.rows[i] = QualityRow(
                _u16(b, k),
                _u16(b, k + 2),
                _u16(b, k + 4),
                _u16(b, k + 6),
                _u16(b, k + 8),
                uint8(b[k + 10]),
                uint8(b[k + 11]),
                uint32(bytes4(b[k + 12:k + 16])),
                uint8(b[k + 16]),
                uint8(b[k + 17])
            );
        }
        // The host authenticates the assignment preimages. Bound its installed
        // weights even for a previous context with a different committee size.
        uint256 total = 0;
        if (scope.seats.length != e.n) revert InvalidEvidence();
        for (uint256 i = 0; i < e.n; ++i) {
            Seat memory seat = scope.seats[i];
            if (seat.weight == 0 || seat.id == 0 || (i > 0 && scope.seats[i - 1].id >= seat.id)) {
                revert InvalidEvidence();
            }
            total += seat.weight;
        }
        if (total > 65536) revert InvalidEvidence();
        Service.validate(scope.policy);
        Service.classify(scope.seats, e, scope.policy);
    }

    /// @dev Reset may have a different previous context and nonzero native
    /// counters. Only initial genesis requires two identical zero records.
    function genesis(bytes calldata pair, bytes32 expectedStatHash, Scope memory initial)
        internal
        pure
        returns (QualityEvidence memory e)
    {
        e = current(pair, expectedStatHash, initial, initial);
        uint256 end = 2 + uint256(_u16(pair, 0));
        if (
            e.observationRound != 0 || bytes7(pair[3:10]) != 0
                || keccak256(pair[2:end]) != keccak256(pair[end:])
        ) revert InvalidEvidence();
    }

    function current(
        bytes calldata pair,
        bytes32 expectedStatHash,
        Scope memory previous,
        Scope memory active
    ) internal pure returns (QualityEvidence memory e) {
        if (pair.length < 2 + 2 * MIN_RECORD || pair.length > 2 + 2 * MAX_RECORD) revert InvalidEvidence();
        uint256 end = 2 + uint256(_u16(pair, 0));
        if (
            end < 2 + MIN_RECORD || end > 2 + MAX_RECORD || pair.length < end + MIN_RECORD
                || pair.length > end + MAX_RECORD
        ) {
            revert InvalidEvidence();
        }
        record(pair[2:end], previous);
        e = record(pair[end:], active);
        e.statHash = sha256(pair[2:]);
        if (e.statHash != expectedStatHash) revert InvalidEvidence();
    }
}
