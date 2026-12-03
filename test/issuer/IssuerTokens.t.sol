// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Vm} from "forge-std/Vm.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Errors} from "@openzeppelin/contracts/interfaces/draft-IERC6093.sol";
import {CappedMintToken} from "../../src/issuer/CappedMintToken.sol";
import {FixedSupplyToken} from "../../src/issuer/FixedSupplyToken.sol";
import {IssuerDeployer} from "./IssuerDeployer.sol";

contract IssuerTokensTest is IssuerDeployer {
    address private constant HOLDER = address(0xa11ce);
    address private constant MINTER = address(0x3117);

    function testFixedSupplyIsMintedOnceToTheHolder() public {
        vm.recordLogs();
        FixedSupplyToken token = _deployFixed("Acme Token", "ACME", HOLDER, 1_000e18);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].topics[0], IERC20.Transfer.selector);
        assertEq(logs[0].topics[1], bytes32(0));
        assertEq(logs[0].topics[2], bytes32(uint256(uint160(HOLDER))));
        assertEq(token.name(), "Acme Token");
        assertEq(token.symbol(), "ACME");
        assertEq(token.decimals(), 18);
        assertEq(token.totalSupply(), 1_000e18);
        assertEq(token.balanceOf(HOLDER), 1_000e18);
        assertEq(token.balanceOf(address(this)), 0);
    }

    /// A wallet recognizes the template by one runtime hash, whatever the constructor arguments are.
    function testRuntimeHashDoesNotDependOnTheArguments() public {
        bytes32 fixedHash = _runtimeHash("FixedSupplyToken");
        assertEq(address(_deployFixed("A", "B", HOLDER, 1)).codehash, fixedHash);
        assertEq(
            address(_deployFixed(_text(64), _text(16), address(this), type(uint256).max)).codehash,
            fixedHash
        );
        bytes32 cappedHash = _runtimeHash("CappedMintToken");
        assertEq(address(_deployCapped("A", "B", HOLDER, 0, 1, MINTER)).codehash, cappedHash);
        assertEq(
            address(
                _deployCapped(
                    _text(64), _text(16), address(this), 7, type(uint256).max, address(this)
                )
            )
            .codehash,
            cappedHash
        );
    }

    function testNameAndSymbolLimits() public {
        uint256[2] memory badName = [uint256(0), 65];
        uint256[2] memory badSymbol = [uint256(0), 17];
        for (uint256 i; i < 2; ++i) {
            vm.expectRevert(FixedSupplyToken.BadName.selector);
            this.deployFixed(_text(badName[i]), "A", HOLDER);
            vm.expectRevert(FixedSupplyToken.BadSymbol.selector);
            this.deployFixed("A", _text(badSymbol[i]), HOLDER);
            vm.expectRevert(CappedMintToken.BadName.selector);
            this.deployCapped(_text(badName[i]), "A", 0, 1, MINTER);
            vm.expectRevert(CappedMintToken.BadSymbol.selector);
            this.deployCapped("A", _text(badSymbol[i]), 0, 1, MINTER);
        }
        vm.expectRevert(
            abi.encodeWithSelector(IERC20Errors.ERC20InvalidReceiver.selector, address(0))
        );
        this.deployFixed("A", "B", address(0));
    }

    function testOnlyTheMinterCreatesUnitsUpToTheCap() public {
        CappedMintToken token = _deployCapped("Acme", "ACME", HOLDER, 60, 100, MINTER);
        assertEq(token.cap(), 100);
        assertEq(token.minter(), MINTER);

        vm.prank(HOLDER);
        vm.expectRevert(CappedMintToken.NotMinter.selector);
        token.mint(HOLDER, 1);

        vm.startPrank(MINTER);
        vm.expectRevert(CappedMintToken.CapExceeded.selector);
        token.mint(HOLDER, 41);
        token.mint(address(this), 40);
        vm.expectRevert(CappedMintToken.CapExceeded.selector);
        token.mint(HOLDER, 1);
        // The minter has no power over existing balances.
        vm.expectRevert(
            abi.encodeWithSelector(IERC20Errors.ERC20InsufficientAllowance.selector, MINTER, 0, 1)
        );
        token.transferFrom(HOLDER, MINTER, 1);
        vm.stopPrank();
        assertEq(token.totalSupply(), 100);
        assertEq(token.balanceOf(HOLDER), 60);

        vm.expectRevert(CappedMintToken.CapExceeded.selector);
        this.deployCapped("A", "B", 2, 1, MINTER);
        vm.expectRevert(CappedMintToken.BadMinter.selector);
        this.deployCapped("A", "B", 0, 1, address(0));
    }

    function testFuzzTransfersAreExact(uint256 supply, uint256 amount, bool delegated) public {
        amount = bound(amount, 0, supply);
        FixedSupplyToken token = _deployFixed("Acme", "ACME", address(this), supply);
        if (delegated) {
            assertTrue(token.approve(MINTER, amount));
            vm.prank(MINTER);
            assertTrue(token.transferFrom(address(this), HOLDER, amount));
            assertEq(
                token.allowance(address(this), MINTER), amount == type(uint256).max ? amount : 0
            );
        } else {
            assertTrue(token.transfer(HOLDER, amount));
        }
        assertEq(token.balanceOf(HOLDER), amount);
        assertEq(token.balanceOf(address(this)), supply - amount);
        assertEq(token.totalSupply(), supply);
    }

    function deployFixed(string memory name, string memory symbol, address holder) external {
        _deployFixed(name, symbol, holder, 1);
    }

    function deployCapped(
        string memory name,
        string memory symbol,
        uint256 initialSupply,
        uint256 cap,
        address minter
    ) external {
        _deployCapped(name, symbol, HOLDER, initialSupply, cap, minter);
    }
}

/// Calls the token as four actors, one of them the minter. Expected refusals are swallowed.
contract CappedMintHandler is IssuerDeployer {
    CappedMintToken public immutable TOKEN;
    uint256 public minted;

    constructor() {
        TOKEN = _deployCapped("Acme", "ACME", address(1), 1_000, 10_000, address(4));
        minted = 1_000;
    }

    function mint(uint256 caller, uint256 to, uint256 amount) external {
        address sender = _actor(caller);
        amount = bound(amount, 0, 4_000);
        vm.prank(sender);
        try TOKEN.mint(_actor(to), amount) {
            assertEq(sender, address(4));
            minted += amount;
        } catch {}
    }

    function transfer(uint256 from, uint256 to, uint256 amount) external {
        address sender = _actor(from);
        amount = bound(amount, 0, TOKEN.balanceOf(sender));
        vm.prank(sender);
        assertTrue(TOKEN.transfer(_actor(to), amount));
    }

    function _actor(uint256 seed) private pure returns (address) {
        return address(uint160(1 + seed % 4));
    }
}

contract CappedMintInvariantTest is IssuerDeployer {
    CappedMintHandler private handler;

    function setUp() public {
        handler = new CappedMintHandler();
        targetContract(address(handler));
        bytes4[] memory selectors = new bytes4[](2);
        selectors[0] = CappedMintHandler.mint.selector;
        selectors[1] = CappedMintHandler.transfer.selector;
        targetSelector(FuzzSelector(address(handler), selectors));
    }

    function invariant_supplyIsWhatTheMinterCreatedWithinTheCap() public view {
        CappedMintToken token = handler.TOKEN();
        uint256 sum;
        for (uint160 i = 1; i <= 4; ++i) {
            sum += token.balanceOf(address(i));
        }
        assertEq(token.totalSupply(), handler.minted());
        assertEq(token.totalSupply(), sum);
        assertLe(token.totalSupply(), token.cap());
    }
}
