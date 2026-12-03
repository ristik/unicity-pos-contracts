// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @title Fixed-supply token for the Unicity EVM
/// @notice The whole supply is minted once, at deployment. Nobody can mint, freeze or change
/// anything afterwards. Amounts have 18 decimals.
contract FixedSupplyToken is ERC20 {
    error BadName();
    error BadSymbol();

    /// @param name_ Display name, 1 to 64 bytes.
    /// @param symbol_ Ticker, 1 to 16 bytes. Use printable ASCII without spaces.
    /// @param holder Receives the whole supply.
    /// @param supply Supply in base units: 1,000 tokens are 1000 * 10^18.
    constructor(string memory name_, string memory symbol_, address holder, uint256 supply)
        ERC20(name_, symbol_)
    {
        if (bytes(name_).length == 0 || bytes(name_).length > 64) revert BadName();
        if (bytes(symbol_).length == 0 || bytes(symbol_).length > 16) revert BadSymbol();
        _mint(holder, supply);
    }
}
