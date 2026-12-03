// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @title Capped token with one mint authority for the Unicity EVM
/// @notice `minter` can create new units until the total supply reaches `cap`. It has no other
/// power, and neither value can change after deployment. Amounts have 18 decimals.
contract CappedMintToken is ERC20 {
    // Set only in the constructor. Storage, not `immutable`, so that every issuer's token has the
    // same runtime code hash.
    uint256 public cap;
    address public minter;

    error BadName();
    error BadSymbol();
    error BadMinter();
    error NotMinter();
    error CapExceeded();

    /// @param name_ Display name, 1 to 64 bytes.
    /// @param symbol_ Ticker, 1 to 16 bytes. Use printable ASCII without spaces.
    /// @param holder Receives the initial supply.
    /// @param initialSupply Base units minted at deployment, at most `cap_`. May be zero.
    /// @param cap_ The largest total supply there can ever be, in base units.
    /// @param minter_ The mint authority. Use a multisig: it cannot be replaced.
    constructor(
        string memory name_,
        string memory symbol_,
        address holder,
        uint256 initialSupply,
        uint256 cap_,
        address minter_
    ) ERC20(name_, symbol_) {
        if (bytes(name_).length == 0 || bytes(name_).length > 64) {
            revert BadName();
        }
        if (bytes(symbol_).length == 0 || bytes(symbol_).length > 16) revert BadSymbol();
        if (minter_ == address(0)) revert BadMinter();
        cap = cap_;
        minter = minter_;
        _mintCapped(holder, initialSupply);
    }

    /// @notice Creates `amount` new base units for `to`.
    function mint(address to, uint256 amount) external {
        if (msg.sender != minter) revert NotMinter();
        _mintCapped(to, amount);
    }

    function _mintCapped(address to, uint256 amount) private {
        _mint(to, amount);
        if (totalSupply() > cap) revert CapExceeded();
    }
}
