// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

// Wire widths bound casts. Cursor fields start at zero. Each packet can call the helpers for at most sixteen operations.
// forge-lint: disable-start(unsafe-typecast,uninitialized-local,calls-loop)

import {NB2Gap} from "../../NB2Gap.sol";
import {FlatBindings} from "./FlatBindings.sol";
import {FlatLineage} from "./FlatLineage.sol";
import {FlatNative} from "./FlatNative.sol";
import {FlatPacket as Packet} from "./FlatPacket.sol";
import {FlatReceipts} from "./FlatReceipts.sol";
import {FlatSparse} from "./FlatSparse.sol";
import {NativeBridgeVerifier11} from "./NativeBridgeVerifier11.sol";
import {
    FlatConfig,
    FlatPart,
    FlatClaim,
    FlatVerdict,
    FlatHash,
    FlatWire as W,
    BadPacket,
    BadPredecessor,
    BadPage,
    BadStep,
    BadGapProof,
    BadBinding
} from "./FlatTypes.sol";

interface INativeBridgeRecovery11 {
    function run(bytes calldata packet) external;
    function advanceGaps(bytes calldata packet) external;

    event NB2Progress11(bytes32 indexed session, uint64 seq, bytes32 stateDigest);
    event NB2Complete11(
        bytes32 indexed session,
        uint64 seq,
        bytes32 domain,
        bytes32 eta,
        uint64 minSegment,
        bytes32 asset,
        address recipient,
        uint256 amount
    );
    event NB2Gap11(
        bytes32 indexed session,
        uint64 seq,
        bytes32 domain,
        bytes32 eta,
        uint64 minSegment,
        bytes32 asset,
        address recipient,
        uint256 amount,
        uint64 nextSegment,
        bytes32 head
    );
}

abstract contract FlatRecovery {
    // Re-declare the interface events for the implementation ABI. The dispatcher
    // checks the raw argument so that even malformed ABI offsets return BadPacket.
    event NB2Progress11(bytes32 indexed session, uint64 seq, bytes32 stateDigest);
    event NB2Complete11(
        bytes32 indexed session,
        uint64 seq,
        bytes32 domain,
        bytes32 eta,
        uint64 minSegment,
        bytes32 asset,
        address recipient,
        uint256 amount
    );
    event NB2Gap11(
        bytes32 indexed session,
        uint64 seq,
        bytes32 domain,
        bytes32 eta,
        uint64 minSegment,
        bytes32 asset,
        address recipient,
        uint256 amount,
        uint64 nextSegment,
        bytes32 head
    );

    bytes32 private constant ARCHIVE_STEP = keccak256("UNICITY_NB2_ARCHIVE_STEP");
    uint64 private constant SEGMENT_LIMIT = 1 << 48;

    FlatLineage public immutable LINEAGE;
    FlatReceipts public immutable RECEIPTS;
    bytes32 public immutable DOMAIN;
    address public immutable VAULT;
    uint16 private immutable _NETWORK;
    uint32 private immutable _EVM_PARTITION;
    uint32 private immutable _AGG_PARTITION;
    bytes32 private immutable _SHARD_PREFIX;
    bytes1 private immutable _SHARD_TAIL;
    uint256 private immutable _SHARD_LEN;
    bytes32 private immutable _TYPE;
    bytes32 private immutable _COIN;
    uint64 private immutable _CHAIN_ID;

    struct Cursor {
        uint8 phase;
        uint64 seq;
        uint64 pos;
        uint64 levels;
        uint64 transfers;
        bytes32 seen;
        bytes32 claims;
        FlatPart part;
    }

    struct Maps {
        bytes32[257] sidEmpty;
        bytes32[257] claimEmpty;
        FlatSparse.Cache cache;
        FlatNative.Batch pending;
    }

    struct GapCursor {
        FlatVerdict verdict;
        uint64 seq;
        uint64 start;
        bytes32 head;
    }

    constructor(FlatConfig memory cfg, uint64 chainId, FlatLineage lineage, FlatReceipts receipts) {
        _CHAIN_ID = chainId;
        LINEAGE = lineage;
        RECEIPTS = receipts;
        DOMAIN = cfg.domain;
        VAULT = cfg.vault;
        _NETWORK = cfg.network;
        _EVM_PARTITION = cfg.evmPartition;
        _AGG_PARTITION = cfg.aggPartition;
        _SHARD_PREFIX = W.mword(cfg.evmShard, 0);
        _SHARD_TAIL = cfg.evmShard.length == 33 ? cfg.evmShard[32] : bytes1(0);
        _SHARD_LEN = cfg.evmShard.length;
        _TYPE = cfg.tokenType;
        _COIN = cfg.coin;
    }

    fallback() external {
        if (msg.sig == INativeBridgeRecovery11.run.selector) {
            _run(Packet.argument(msg.data));
        } else if (msg.sig == INativeBridgeRecovery11.advanceGaps.selector) {
            _advance(Packet.argument(msg.data));
        } else {
            revert BadPacket();
        }
    }

    /// @dev Deployment identity: the generation, this contract's runtime hash and the dependency
    /// pins. The implementation refuses when a pinned dependency no longer matches.
    function _identity()
        internal
        view
        virtual
        returns (bytes32 generation, bytes32 runtimeHash, bytes32 pins);

    /// @dev Common to run and advanceGaps: the validated chain ID, then the session binding.
    function _session(Packet.Header memory h) private view returns (bytes32) {
        if (block.chainid != _CHAIN_ID) revert BadPredecessor();
        (bytes32 generation, bytes32 runtimeHash, bytes32 pins) = _identity();
        return FlatBindings.session(
            generation, DOMAIN, VAULT, address(this), runtimeHash, pins, h.size, h.root
        );
    }

    function _run(bytes calldata b) private {
        Packet.Run memory r = Packet.frameRun(b);
        bytes32 session = _session(r.header);
        Cursor memory s;
        if (r.resume) s = _predecessor(b, r, session);
        Packet.authenticatePages(r, b);
        Maps memory maps;
        maps.sidEmpty = FlatSparse.defaults(FlatHash.SID_NODE);
        maps.claimEmpty = FlatSparse.defaults(FlatHash.CLAIM_NODE);
        // Certificates come from the packet's pages only, each from bytes of its own.
        maps.pending = FlatNative.batch(r.pageCount * 4096);
        if (!r.resume) {
            bytes memory prelude = Packet.read(r, b, 0, 14);
            if (bytes6(W.mword(prelude, 0)) != W.PRELUDE) revert BadStep();
            s.levels = uint64(bytes8(W.mword(prelude, 6)));
            if (s.levels == 0) revert BadStep();
            s.phase = 1;
            s.pos = 14;
            s.seen = maps.sidEmpty[256];
            s.claims = maps.claimEmpty[256];
        }

        FlatConfig memory cfg = _config();
        FlatVerdict memory verdict;
        for (uint256 i; i < r.opCount; ++i) {
            uint8 opcode = r.operations[i].opcode;
            // Opcode 4, a root mint with its deposit by path, stands where opcode 1 does.
            if (opcode != s.phase && (opcode != 4 || s.phase != 1)) revert BadStep();
            // Large temporary ABI buffers are reused on every operation. The
            // cursor, map and pending B1 buffer already live below this pointer.
            uint256 scratch = W.freeMemory();
            verdict = _step(b, r, s, maps, cfg, opcode, r.operations[i].pos);
            if (s.phase == 0) {
                if (i + 1 != r.opCount) revert BadStep();
            } else {
                W.releaseMemory(scratch);
            }
        }
        if (r.used != (uint256(1) << r.pageCount) - 1) revert BadPage();
        // T1 order: operations, unused pages, pending batches, then the counter.
        FlatNative.flush(maps.pending);
        if (s.seq == type(uint64).max) revert BadStep();
        ++s.seq;
        if (s.phase == 0) {
            emit NB2Complete11(
                session,
                s.seq,
                verdict.domain,
                verdict.eta,
                verdict.minSegment,
                verdict.asset,
                verdict.recipient,
                verdict.amount
            );
        } else {
            emit NB2Progress11(session, s.seq, _digest(session, s));
        }
    }

    function _step(
        bytes calldata b,
        Packet.Run memory r,
        Cursor memory s,
        Maps memory maps,
        FlatConfig memory cfg,
        uint8 opcode,
        uint256 p
    ) private view returns (FlatVerdict memory verdict) {
        FlatPart memory next;
        FlatClaim memory claim;
        bytes32 sid;
        if (s.phase == 3) {
            (bytes memory pair, uint256 pos) = Packet.blob(r, b, s.pos, 0, W.MAX_PAIR);
            uint8 ending = --s.transfers != 0 ? 0 : s.levels == 1 ? 2 : 1;
            try LINEAGE.transfer(cfg, s.part, ending, pair) returns (
                FlatPart memory result,
                bytes32 source,
                FlatClaim memory anchor,
                FlatVerdict memory v
            ) {
                (next, sid, claim, verdict) = (result, source, anchor, v);
            } catch {
                revert BadStep();
            }
            s.pos = uint64(pos);
            if (ending == 1) {
                --s.levels;
                s.phase = 2;
            } else if (ending == 2) {
                if (pos != r.header.size) revert BadStep();
                s.phase = 0;
            }
            (s.seen, p) = FlatSparse.sid(b, p, sid, s.seen, maps.sidEmpty);
        } else {
            FlatClaim memory deposit;
            (next, sid, claim, deposit) = _mint(b, r, s, cfg, opcode);
            (s.seen, p) = FlatSparse.sid(b, p, sid, s.seen, maps.sidEmpty);
            if (opcode == 1) {
                (s.claims, p) = FlatSparse.claim(
                    b, p, deposit, s.claims, maps.claimEmpty, maps.cache, maps.pending
                );
            }
            s.phase = 3;
        }
        (s.claims,) =
            FlatSparse.claim(b, p, claim, s.claims, maps.claimEmpty, maps.cache, maps.pending);
        W.copyPart(s.part, next);
    }

    function _mint(
        bytes calldata b,
        Packet.Run memory r,
        Cursor memory s,
        FlatConfig memory cfg,
        uint8 opcode
    )
        private
        view
        returns (
            FlatPart memory next,
            bytes32 sid,
            FlatClaim memory claim,
            FlatClaim memory deposit
        )
    {
        // A root's allocation is exactly what its opcode says: empty, or the witness of the deposit.
        uint256 least = opcode == 4 ? W.WITNESS : 0;
        uint256 cap = opcode == 1 ? 0 : W.allocationCap(s.phase);
        (bytes memory alloc, uint256 p) = Packet.blob(r, b, s.pos, least, cap);
        (bytes memory mint, uint256 q) = Packet.blob(r, b, p, 0, W.mintCap(s.phase));
        (bytes memory proof, uint256 end) = Packet.blob(r, b, q, 0, W.MAX_MINT_PROOF);
        s.transfers = uint64(bytes8(W.mword(Packet.read(r, b, end, 8), 0)));
        if (s.transfers == 0) revert BadStep();
        s.pos = uint64(end + 8);
        try LINEAGE.mint(cfg, s.part, opcode != 2, alloc, mint, proof) returns (
            FlatPart memory result,
            bytes32 source,
            FlatClaim memory anchor,
            FlatClaim memory funding
        ) {
            return (result, source, anchor, funding);
        } catch {
            revert BadStep();
        }
    }

    function _digest(bytes32 session, Cursor memory s) private pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                FlatHash.STATE,
                session,
                s.phase,
                s.seq,
                s.pos,
                s.levels,
                s.transfers,
                s.seen,
                s.claims,
                s.part.owner.prefix,
                s.part.owner.tail,
                s.part.state,
                s.part.tokenID,
                s.part.amount,
                s.part.parentLink,
                s.part.parentManifest
            )
        );
    }

    function _predecessor(bytes calldata b, Packet.Run memory r, bytes32 session)
        private
        view
        returns (Cursor memory s)
    {
        bytes calldata opened = b[43:333];
        s.phase = uint8(W.number(opened, 0, 1));
        s.seq = uint64(W.number(opened, 1, 8));
        s.pos = uint64(W.number(opened, 9, 8));
        s.levels = uint64(W.number(opened, 17, 8));
        s.transfers = uint64(W.number(opened, 25, 8));
        s.seen = W.word(opened, 33);
        s.claims = W.word(opened, 65);
        s.part.owner.prefix = W.word(opened, 97);
        s.part.owner.tail = bytes1(W.word(opened, 129));
        s.part.state = W.word(opened, 130);
        s.part.tokenID = W.word(opened, 162);
        s.part.amount = uint256(W.word(opened, 194));
        s.part.parentLink = W.word(opened, 226);
        s.part.parentManifest = W.word(opened, 258);
        if (
            s.seq == 0 || s.pos < 14 || s.pos > r.header.size || s.levels == 0 || s.part.amount == 0
        ) {
            revert BadPredecessor();
        }
        if (s.phase == 2) {
            if (
                s.transfers != 0 || s.part.owner.prefix != 0 || s.part.owner.tail != 0
                    || s.part.state != 0
            ) {
                revert BadPredecessor();
            }
        } else if (s.phase == 3) {
            if (
                s.transfers == 0 || s.part.parentLink != 0 || s.part.parentManifest != 0
                    || (bytes1(s.part.owner.prefix) != 0x02 && bytes1(s.part.owner.prefix) != 0x03)
            ) {
                revert BadPredecessor();
            }
        } else {
            revert BadPredecessor();
        }
        bytes memory data = _receipt(
            b[r.receiptPos:r.receiptEnd],
            session,
            INativeBridgeRecovery11.NB2Progress11.selector,
            64
        );
        if (
            uint256(W.mword(data, 0)) != s.seq
                || W.mword(data, 32) != keccak256(abi.encodePacked(FlatHash.STATE, session, opened))
        ) revert BadPredecessor();
    }

    function _receipt(bytes calldata proof, bytes32 session, bytes32 topic, uint256 width)
        private
        view
        returns (bytes memory)
    {
        try RECEIPTS.receipt(
            FlatReceipts.ReceiptEnv(_NETWORK, _EVM_PARTITION, _shard(), address(this)), proof
        ) returns (
            FlatClaim memory claim, bytes32[] memory topics, bytes memory data
        ) {
            if (
                topics.length != 2 || topics[0] != topic || topics[1] != session
                    || data.length != width
                    || (claim.packed.length != 0 && !FlatNative.singleton(claim))
            ) revert BadPredecessor();
            return data;
        } catch {
            revert BadPredecessor();
        }
    }

    function _advance(bytes calldata b) private {
        Packet.Gaps memory g = Packet.frameGaps(b);
        bytes32 session = _session(g.header);
        GapCursor memory cursor = _gapPredecessor(b[g.receiptPos:g.receiptEnd], g, session);
        uint256 end = uint256(cursor.start) + g.count;
        if (end >= SEGMENT_LIMIT || cursor.seq == type(uint64).max) revert BadStep();
        uint256 scratch;
        assembly ("memory-safe") { scratch := mload(0x40) }
        for (uint256 i; i < g.count; ++i) {
            (bool ok, bytes32 root) = NB2Gap.rootAt(
                uint256(cursor.verdict.eta), W.offset(b) + g.gapsPos + i * 257, 6, scratch
            );
            if (!ok) revert BadGapProof(i);
            cursor.head = _archiveHead(scratch, uint64(cursor.start + i), cursor.head, root);
        }
        FlatVerdict memory v = cursor.verdict;
        emit NB2Gap11(
            session,
            cursor.seq + 1,
            v.domain,
            v.eta,
            v.minSegment,
            v.asset,
            v.recipient,
            v.amount,
            uint64(end),
            cursor.head
        );
    }

    function _archiveHead(uint256 p, uint64 index, bytes32 head, bytes32 root)
        private
        view
        returns (bytes32 result)
    {
        bytes32 label = ARCHIVE_STEP;
        bytes32 domain = DOMAIN;
        assembly ("memory-safe") {
            mstore(p, label)
            mstore(add(p, 32), domain)
            mstore(add(p, 64), shl(192, index))
            mstore(add(p, 72), head)
            mstore(add(p, 104), root)
            result := keccak256(p, 136)
        }
    }

    function _gapPredecessor(bytes calldata proof, Packet.Gaps memory g, bytes32 session)
        private
        view
        returns (GapCursor memory cursor)
    {
        bytes memory data = g.kind == 1
            ? _receipt(proof, session, INativeBridgeRecovery11.NB2Complete11.selector, 224)
            : _receipt(proof, session, INativeBridgeRecovery11.NB2Gap11.selector, 288);
        uint256 seq = uint256(W.mword(data, 0));
        uint256 minSegment = uint256(W.mword(data, 96));
        uint256 recipient = uint256(W.mword(data, 160));
        uint256 start = g.kind == 1 ? minSegment : uint256(W.mword(data, 224));
        if (
            seq == 0 || seq > type(uint64).max || minSegment > start || start >= SEGMENT_LIMIT
                || recipient > type(uint160).max
        ) revert BadPredecessor();
        cursor.verdict = FlatVerdict(
            W.mword(data, 32),
            W.mword(data, 64),
            uint64(minSegment),
            W.mword(data, 128),
            address(uint160(recipient)),
            uint256(W.mword(data, 192))
        );
        FlatVerdict memory v = cursor.verdict;
        if (
            v.domain != DOMAIN || v.asset != FlatHash.ASSET || v.amount == 0
                || v.recipient == address(0) || v.recipient == VAULT
        ) revert BadPredecessor();
        cursor.seq = uint64(seq);
        cursor.start = uint64(start);
        cursor.head = g.kind == 1 ? g.startHead : W.mword(data, 256);
    }

    function _shard() private view returns (bytes memory out) {
        out = new bytes(_SHARD_LEN);
        bytes32 prefix = _SHARD_PREFIX;
        assembly ("memory-safe") { mstore(add(out, 32), prefix) }
        if (_SHARD_LEN == 33) out[32] = _SHARD_TAIL;
    }

    function _config() private view returns (FlatConfig memory) {
        return
            FlatConfig(
                DOMAIN, _NETWORK, _EVM_PARTITION, _AGG_PARTITION, _shard(), VAULT, _TYPE, _COIN
            );
    }
}

/// @notice Receipt-chained NB2 v1.1 verifier with a fixed generation and dependency graph.
contract NativeBridgeRecovery11 is FlatRecovery {
    NativeBridgeVerifier11 public immutable ORDINARY;
    bytes32 public immutable ORDINARY_HASH;
    bytes32 public immutable REGISTRY_HASH;
    bytes32 public immutable LINEAGE_HASH;
    bytes32 public immutable RECEIPTS_HASH;
    bytes32 public immutable PINS;
    bytes32 public immutable GENERATION;

    constructor(
        bytes memory gamma,
        NativeBridgeVerifier11 ordinary,
        bytes32 salt,
        FlatBindings.ReleaseInputs memory release,
        bytes32 expectedPins
    )
        FlatRecovery(
            ordinary.readConfig(gamma),
            ordinary.readChainId(gamma),
            ordinary.LINEAGE(),
            ordinary.RECEIPTS()
        )
    {
        ORDINARY = ordinary;
        ORDINARY_HASH = address(ordinary).codehash;
        REGISTRY_HASH = ordinary.REGISTRY_HASH();
        LINEAGE_HASH = ordinary.LINEAGE_HASH();
        RECEIPTS_HASH = ordinary.RECEIPTS_HASH();
        PINS = FlatBindings.pins(
            release,
            address(ordinary),
            ORDINARY_HASH,
            address(RECEIPTS),
            RECEIPTS_HASH,
            REGISTRY_HASH,
            address(LINEAGE),
            LINEAGE_HASH
        );
        if (
            PINS != expectedPins || salt == 0 || VAULT == address(this)
                || VAULT == address(ordinary) || address(LINEAGE).codehash != LINEAGE_HASH
                || address(RECEIPTS).codehash != RECEIPTS_HASH
                || FlatNative.REGISTRY.codehash != REGISTRY_HASH || release.certDescriptor == 0
                || release.memberDescriptor == 0 || release.registryLayout == 0
                || release.executionDescriptor == 0 || release.buildIndex == 0
                || release.primitiveVectors == 0
        ) revert BadBinding();
        GENERATION = FlatBindings.generation(salt, DOMAIN);
    }

    function _identity() internal view override returns (bytes32, bytes32, bytes32) {
        if (
            address(ORDINARY).codehash != ORDINARY_HASH || address(LINEAGE).codehash != LINEAGE_HASH
                || address(RECEIPTS).codehash != RECEIPTS_HASH
                || FlatNative.REGISTRY.codehash != REGISTRY_HASH
        ) {
            revert BadPredecessor();
        }
        return (GENERATION, address(this).codehash, PINS);
    }
}
