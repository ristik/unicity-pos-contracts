// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import "./QualityBase.sol";

/// Rosters after a change of the minimum bond or the voting limit. The root reads the same file.
contract StakeVectorsTest is QualityBase {
    function test_sharedStakeValues() public view {
        string memory raw = vm.readFile("test/p85/fixtures/stake-values.json");
        uint256 unit = vm.parseJsonUint(raw, ".unit") * 1 ether;
        uint256 i;
        for (;; ++i) {
            string memory path = string.concat(".cases[", vm.toString(i), "]");
            if (!vm.keyExistsJson(raw, path)) break;
            bool accepted;
            try this.check(raw, path, unit) returns (bool ok) {
                accepted = ok;
            } catch (bytes memory reason) {
                assertEq(bytes4(reason), InvalidSnapshot.selector);
            }
            assertEq(
                accepted,
                vm.parseJsonBool(raw, string.concat(path, ".accepted")),
                vm.parseJsonString(raw, string.concat(path, ".name"))
            );
        }
        assertGt(i, 20);
    }

    function check(string calldata raw, string calldata path, uint256 unit)
        external
        pure
        returns (bool)
    {
        Seat[] memory old = _seats(raw, string.concat(path, ".old"));
        uint256[] memory reasons = vm.parseJsonUintArray(raw, string.concat(path, ".reasons"));
        uint8[] memory why = new uint8[](reasons.length);
        for (uint256 i; i < why.length; ++i) {
            why[i] = uint8(reasons[i]);
        }
        PolicySpec memory p = policy(false);
        p.bondUnit = uint128(unit);
        p.minBond = uint128(vm.parseJsonUint(raw, string.concat(path, ".minimum")) * 1 ether);
        p.maxVotingStake = uint128(vm.parseJsonUint(raw, string.concat(path, ".limit")) * 1 ether);
        bool service = vm.parseJsonUint(raw, string.concat(path, ".authority")) == 1;
        uint16 excluded = uint16(vm.parseJsonUint(raw, string.concat(path, ".excluded")));
        Classes memory c;
        c.silent = c.poor = c.poorEvm = uint16(
            vm.parseJsonUint(raw, string.concat(path, ".silent"))
        );
        if (service) c.healthy = uint16((1 << old.length) - 1) & ~c.poor;
        return Limits.checkProven(
            p,
            old,
            _seats(raw, string.concat(path, ".next")),
            old,
            c,
            Mode(vm.parseJsonUint(raw, string.concat(path, ".mode"))),
            why,
            service,
            0,
            excluded
        );
    }

    function _seats(string calldata raw, string memory path)
        private
        pure
        returns (Seat[] memory seats)
    {
        uint256[][] memory rows = abi.decode(vm.parseJson(raw, path), (uint256[][]));
        seats = new Seat[](rows.length);
        for (uint256 i; i < rows.length; ++i) {
            uint256[] memory row = rows[i];
            seats[i].id = uint64(row[0]);
            seats[i].generation = 1;
            seats[i].principal = row[1] * 1 ether;
            seats[i].weight = seats[i].rawWeight = uint64(row[2]);
            if (row.length >= 4) seats[i].rootKeyHash = bytes32(row[3]);
            if (row.length == 5) seats[i].weight = uint64(row[4]);
        }
    }
}
