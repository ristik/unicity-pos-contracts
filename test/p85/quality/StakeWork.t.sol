// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import "./QualityBase.sol";

/// The rule on groups is the only part of a trial whose cost grows with the votes. A uniform cut of sixteen equal seats visits every
/// cell of its table.
contract StakeWorkTest is QualityBase {
    function groupsGas(uint256 n, uint256 v, uint256 v1) external view returns (uint256 g) {
        Limits.Base memory b;
        b.old = new Seat[](n);
        Limits.Trial memory t;
        t.n = n;
        uint256 w;
        for (uint256 i; i < n; ++i) {
            b.old[i].weight = uint64(v);
            t.prior[i] = v;
            t.votes[i] = v1;
            w += v;
        }
        b.fault = (w - 1) / 3;
        g = gasleft();
        bool ok = Limits.groups(b, t, 0, (n * v1 - 1) / 3);
        g -= gasleft();
        require(ok, "refused");
    }

    function test_fullTrialsFitTheElectionCall() public {
        uint256 most = this.groupsGas(16, Service.MAX_SEAT_VOTES, 10);
        emit log_named_uint("gas of one full trial", most);
        // The 32 trials of a page and the final check, beside about 5 million for the rest of the call.
        assertLt(33 * most, 5_700_000);
        assertGt(33 * this.groupsGas(16, 256, 128), 60_000_000);
    }
}
