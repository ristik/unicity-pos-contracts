// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

// Certificate parsing bounds claim fields before narrowing. Loop indices start at zero.
// forge-lint: disable-start(unsafe-typecast,uninitialized-local)

import {Nb2Cbor as C} from "../Nb2Cbor.sol";
import {Nb2Cert} from "../Nb2Cert.sol";
import {Nb2Crypto} from "../Nb2Crypto.sol";
import {Nb2Evm} from "../Nb2Evm.sol";
import {FlatClaim, FlatHash, FlatWire as W, BadStep} from "./FlatTypes.sol";
import {FlatNative} from "./FlatNative.sol";

contract FlatReceipts {
    struct ReceiptEnv {
        uint16 network;
        uint32 partition;
        bytes shard;
        address emitter;
    }

    function certificate(
        bytes calldata uc,
        uint16 network,
        uint32 partition,
        bytes32 sid,
        uint64 time
    ) external view returns (FlatClaim memory claim, bytes32 stateRoot) {
        Nb2Cert.Uc memory u = _certificate(uc, network, partition, uc[:0]);
        if (time > u.timestamp || !Nb2Cert.inShard(u, sid)) revert BadStep();
        return (_claim(u), u.stateHash);
    }

    /// @notice A receipt proof that travels by itself: version 1 with a certificate or version 2 with a block-hash path.
    /// @return claim the certificate's claim, which the caller must verify. By path nothing is left to verify and
    ///         `claim.packed` is empty.
    function receipt(ReceiptEnv calldata env, bytes calldata proof)
        external
        view
        returns (FlatClaim memory claim, bytes32[] memory topics, bytes memory data)
    {
        (uint256 version, bytes calldata first, uint256 next) = _open(proof, 2);
        if (version == 1) return _byCertificate(env, first, next);
        (topics, data) = _byPath(env, first, next);
    }

    /// @notice The deposit proof inside a signed root reason, always version 1. With an empty witness the certificate proves
    ///         the header, as above. Otherwise the witness does, the certificate isn't read and `claim.packed` is empty.
    function deposit(ReceiptEnv calldata env, bytes calldata proof, bytes calldata witness)
        external
        view
        returns (FlatClaim memory claim, bytes32[] memory topics, bytes memory data)
    {
        (, bytes calldata first, uint256 next) = _open(proof, 1);
        if (witness.length == 0) return _byCertificate(env, first, next);
        (topics, data) = _byPath(env, witness, next);
    }

    /// @dev Bounds and scans the container. Returns its version, its first byte string and the position after that.
    function _open(bytes calldata proof, uint256 maxVersion)
        private
        pure
        returns (uint256 version, bytes calldata first, uint256 next)
    {
        uint256 p = W.offset(proof);
        if (proof.length > W.MAX_RECEIPT) revert BadStep();
        // Heads, node count and outer caps first; only then the scan, the UC and the header.
        version = W.boundReceipt(p, p + proof.length, maxVersion);
        if (C.scan(p, p + proof.length, false) != 0) revert BadStep();
        uint256 len;
        (p, len, next) = C.bstr(C.version(C.array(p, 6), version));
        first = W.slice(p, len);
    }

    function _byCertificate(ReceiptEnv calldata env, bytes calldata uc, uint256 p)
        private
        view
        returns (FlatClaim memory claim, bytes32[] memory topics, bytes memory data)
    {
        if (env.shard.length == 0) revert BadStep();
        Nb2Cert.Uc memory u = _certificate(uc, env.network, env.partition, env.shard);
        (Nb2Evm.Header memory h, uint256 next) = _header(p);
        if (u.blockHashNull || h.hash != u.blockHash || h.stateRoot != u.stateHash) {
            revert BadStep();
        }
        (topics, data) = _log(env.emitter, h.receiptsRoot, next);
        claim = _claim(u);
    }

    /// @dev The chain's own block-hash history stands in for the certificate, at any age.
    function _byPath(ReceiptEnv calldata env, bytes calldata witness, uint256 p)
        private
        view
        returns (bytes32[] memory topics, bytes memory data)
    {
        (Nb2Evm.Header memory h, uint256 next) = _header(p);
        if (!FlatNative.inHistory(witness, h.number, h.hash)) revert BadStep();
        return _log(env.emitter, h.receiptsRoot, next);
    }

    function _header(uint256 p) private pure returns (Nb2Evm.Header memory h, uint256 next) {
        uint256 len;
        (p, len, next) = C.bstr(p);
        bool ok;
        (ok, h) = Nb2Evm.readHeader(p, len);
        if (!ok) revert BadStep();
    }

    function _log(address emitter, bytes32 receiptsRoot, uint256 p)
        private
        pure
        returns (bytes32[] memory topics, bytes memory data)
    {
        (uint256 txIndex, uint256 logIndex, uint256[] memory positions, uint256[] memory lengths) =
            _receiptPath(p);
        (bool ok, uint256 valuePos, uint256 valueLen) =
            Nb2Evm.trieValue(receiptsRoot, txIndex, positions, lengths);
        if (!ok) revert BadStep();
        (uint256 err, Nb2Evm.Log memory lg) = Nb2Evm.receiptLog(valuePos, valueLen, logIndex);
        if (err != 0 || lg.emitter != emitter) revert BadStep();
        topics = new bytes32[](lg.topicCount);
        for (uint256 i; i < topics.length; ++i) {
            topics[i] = Nb2Evm.topic(lg, i);
        }
        data = W.slice(lg.dataPos, lg.dataLen);
    }

    function _receiptPath(uint256 p)
        private
        pure
        returns (uint256 txIndex, uint256 logIndex, uint256[] memory pos, uint256[] memory len)
    {
        (txIndex, p) = C.uintIn(p, 0, type(uint32).max);
        (logIndex, p) = C.uintIn(p, 0, type(uint32).max);
        (uint256 n, uint256 q) = C.anyArray(p);
        if (n == 0 || n > 65) revert BadStep();
        pos = new uint256[](n);
        len = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            (pos[i], len[i], q) = C.bstr(q);
            if (len[i] > (i + 1 == n ? 49152 : 1024)) revert BadStep();
        }
    }

    function _certificate(
        bytes calldata raw,
        uint16 network,
        uint32 partition,
        bytes calldata shard
    ) private view returns (Nb2Cert.Uc memory u) {
        bool ok;
        (ok, u) = Nb2Cert.parse(W.offset(raw), raw.length);
        if (
            !ok || u.network != network
                || !Nb2Cert.valid(u, partition, W.offset(shard), shard.length) || !Nb2Cert.folds(u)
        ) revert BadStep();
    }

    function _claim(Nb2Cert.Uc memory u) private view returns (FlatClaim memory claim) {
        claim.packed = Nb2Cert.claim(u, u.partition);
        bytes32 seal = Nb2Crypto.sha256Cd(u.sealPos, u.pos + u.len - u.sealPos);
        claim.key = keccak256(
            abi.encodePacked(
                FlatHash.CLAIM_KEY,
                seal,
                uint32(u.partition),
                uint16(u.shardLen),
                W.slice(u.shardPos, u.shardLen)
            )
        );
        claim.value = keccak256(abi.encodePacked(FlatHash.CLAIM_VALUE, sha256(claim.packed)));
    }
}
