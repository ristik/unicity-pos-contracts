// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {P85Flow} from "./P85Flow.sol";
import {EligibilityReader} from "../../src/p85/EligibilityReader.sol";

contract EligibilityReaderTest is P85Flow {
    function _reader() internal view returns (EligibilityReader) {
        return election.reader();
    }

    function test_theReaderIsWiredToTheModulesTheElectionNames() public view {
        assertEq(address(_reader().CUSTODY()), address(custody));
        assertEq(address(_reader().EVIDENCE()), address(evidence));
    }
}
