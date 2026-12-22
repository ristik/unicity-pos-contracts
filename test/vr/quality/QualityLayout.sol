// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {Quality} from "../../../src/vr/Quality.sol";

/// Expose the namespaced registry state to forge inspect for the genesis verifier.
contract QualityLayout {
    Quality.State internal state;
}
