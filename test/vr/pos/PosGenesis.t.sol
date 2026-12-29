// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import {QualityHook} from "./PosBase.sol";

import {MockRootRecords} from "../../p85/MockRootRecords.sol";
import {Test} from "forge-std/Test.sol";
import {VRPosGenesis} from "../../../script/VRPosGenesis.s.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {VRCodec} from "../../../src/vr/VRCodec.sol";
import {IVR, Member} from "../../../src/vr/VRTypes.sol";
import {IQuality} from "../../../src/vr/Quality.sol";
import {QualityQueueFacet} from "../../../src/vr/QualityQueueFacet.sol";
import {StakeCustody} from "../../../src/p85/StakeCustody.sol";
import {ElectionPolicy} from "../../../src/p85/ElectionPolicy.sol";
import {GovernanceParams} from "../../../src/p85/GovernanceParams.sol";
import {Evidence} from "../../../src/p85/Evidence.sol";

/// @notice The PoS-prototype generation's contracts genesis (script/VRPosGenesis.s.sol): VR ids are custody StakingIDs, VR's committee seats
/// carry the digests custody's genesis exposures carry, the adapter is VR's module and custody is holder 0, the multisig is the policy
/// authority, and the election answers to the adapter alone.
contract PosGenesisTest is Test {
    string internal constant OUT = "script/genesis-out/vr-pos-genesis-test";

    function _at(uint256 low) internal pure returns (address) {
        return address(uint160((uint256(0xff) << 152) | low));
    }

    function _input() internal view returns (string memory) {
        string memory plan = vm.readFile("test/vr/fixtures/vr-genesis-input.json");
        plan = vm.replace(plan, "\"rMax\": 8", "\"rMax\": 4");
        plan = vm.replace(plan, "\"nMax\": 16", "\"nMax\": 5");
        plan = vm.replace(plan, "\"vMax\": 16", "\"vMax\": 8");
        plan = vm.replace(plan, "\"maxGas\": 200000000", "\"maxGas\": 200000000");
        string memory pos = string.concat(
            ',"pos":{"bondUnit":"1000000000000000000","treasury":"0x00000000000000000000000000000000000000ee",',
            '"rootNetwork":3,"rootGenesis":"0x1111111111111111111111111111111111111111111111111111111111111111",',
            '"assignmentId":"0x2222222222222222222222222222222222222222222222222222222222222222",',
            '"rewardFunding":"1000000000000000000000","rewardRate":"1000000000000000000","genesisUcTime":1797900000,"cadenceRounds":600,"cadenceSeconds":1200}}'
        );
        bytes memory b = bytes(plan);
        uint256 end = b.length;
        while (b[end - 1] != "}") {
            --end;
        }
        bytes memory head = new bytes(end - 1);
        for (uint256 i; i < end - 1; ++i) {
            head[i] = b[i];
        }
        return string.concat(string(head), pos);
    }

    function _refuse(string memory input, string memory out, bytes memory why) internal {
        vm.createDir(out, true);
        VRPosGenesis s = new VRPosGenesis();
        vm.expectRevert(why);
        s.runWith(input, out);
    }

    function test_theGenesisRefusesANMaxOf6AboveTheSupportedProfile() public {
        _refuse(
            vm.replace(_input(), "\"nMax\": 5", "\"nMax\": 6"),
            string.concat(OUT, "-nmax"),
            bytes("VR PoS genesis: large committee requires compact custody")
        );
    }

    function test_theGenesisRefusesAVMaxAboveTheMeasuredLimit() public {
        _refuse(
            vm.replace(_input(), "\"vMax\": 8", "\"vMax\": 21"),
            string.concat(OUT, "-vmax"),
            bytes("VR PoS genesis: vMax and lMax above the measured limit")
        );
    }

    function test_theGenesisRefusesAnLMaxAboveTheMeasuredLimit() public {
        _refuse(
            vm.replace(_input(), "\"lMax\": 1", "\"lMax\": 2"),
            string.concat(OUT, "-lmax"),
            bytes("VR PoS genesis: vMax and lMax above the measured limit")
        );
    }

    function test_thePoSGenerationsGenesisIsConsistent() public {
        vm.createDir(OUT, true);
        VRPosGenesis s = new VRPosGenesis();
        s.runWith(_input(), OUT);
        IVR vr = IVR(_at(3));
        assertEq(vr.activeModule().module, _at(7));
        assertEq(vr.holderCount(), 1);
        string memory d = vm.readFile(string.concat(OUT, "/deployment.json"));
        address custodyAddr = vm.parseJsonAddress(d, ".custody");
        assertEq(vr.holderAt(0).holder, custodyAddr);
        StakeCustody custody = StakeCustody(payable(custodyAddr));
        assertEq(custody.nextStakingID(), 4);
        Member[] memory c = vr.committee();
        assertEq(c.length, 4);
        for (uint64 id = 1; id <= 4; ++id) {
            assertTrue(vr.ownerOf(id) != address(0));
            assertEq(c[id - 1].id, id, "VR ids are custody ids");
        }
        ElectionPolicy election = ElectionPolicy(vm.parseJsonAddress(d, ".election"));
        assertEq(election.hookCaller(), _at(7));
        GovernanceParams policy = GovernanceParams(vm.parseJsonAddress(d, ".policy"));
        assertEq(policy.AUTHORITY(), _at(9));
        assertEq(vr.config().governor, _at(9));
        assertEq(custody.recordCursor(), 0);
    }

    /// Four members with 200 UCT each and this limit on the stake that counts, in UCT.
    function _governed(string memory limit, string memory raw)
        private
        view
        returns (string memory plan)
    {
        plan = vm.replace(_input(), '"nMax": 5', '"nMax": 16');
        plan = vm.replace(plan, '"vMax": 8', '"vMax": 20');
        plan = vm.replace(
            plan,
            '"rawWeight": 1',
            string.concat('"principal": "200000000000000000000", "rawWeight": ', raw)
        );
        plan = vm.replace(
            plan,
            '"pos":{"bondUnit":"1000000000000000000",',
            string.concat(
                '"qualityProfile":1,"pos":{"bondUnit":"10000000000000000000","minBond":"100000000000000000000",',
                limit,
                '"emergencyRounds":600,"emergencySeconds":1200,'
            )
        );
    }

    function test_theVotingLimitAtGenesisComesFromThePlan() public {
        ElectionPolicy election =
            _first(_governed('"maxVotingStake":"150000000000000000000",', "15"), "-limit");
        assertEq(election.maxVotingStake(), 150 ether);
        assertEq(IQuality(_at(3)).qualityPolicy().maxVotingStake, 150 ether);
        assertEq(IQuality(_at(3)).qualityPolicy().minBond, 100 ether);
        for (uint256 i; i < 4; ++i) {
            assertEq(IVR(_at(3)).committee()[i].rawWeight, 15);
        }
        string memory d = vm.readFile(string.concat(OUT, "-limit/deployment.json"));
        address limits = vm.parseJsonAddress(d, ".qualityLimits");
        assertEq(limits, QualityQueueFacet(_at(12)).LIMITS());
        assertEq(vm.parseJsonBytes32(d, ".qualityLimitsCodeHash"), limits.codehash);
        address core = vm.parseJsonAddress(d, ".selectionCore");
        assertEq(core, address(election.selection().CORE()));
        assertEq(vm.parseJsonBytes32(d, ".selectionCoreCodeHash"), core.codehash);
    }

    function test_aGovernedPlanNamesTheVotingLimit() public {
        string memory out = string.concat(OUT, "-nolimit");
        _refuse(_governed("", "20"), out, bytes("governed stake values"));
        _refuse(
            _governed('"maxVotingStake":"90000000000000000000",', "9"),
            out,
            bytes("governed stake values")
        );
    }

    /// The relations are those of a later change, whatever the largest committee of the plan is.
    function test_theHighestVotingLimitDoesNotDependOnTheCommittee() public {
        string memory out = string.concat(OUT, "-highlimit");
        string memory over = _governed('"maxVotingStake":"40970000000000000000000",', "20");
        _refuse(over, out, bytes("governed stake values"));
        _refuse(vm.replace(over, '"nMax": 16', '"nMax": 8'), out, bytes("governed stake values"));
        string memory most = _governed('"maxVotingStake":"40960000000000000000000",', "20");
        ElectionPolicy election = _first(vm.replace(most, '"nMax": 16', '"nMax": 8'), "-most");
        assertEq(election.maxVotingStake(), 40960 ether);
        assertEq(IQuality(_at(3)).qualityPolicy().maxSeats, 8);
    }

    uint64 internal constant START = 1_797_900_000;

    function _first(string memory plan, string memory suffix)
        private
        returns (ElectionPolicy election)
    {
        string memory out = string.concat(OUT, suffix);
        vm.createDir(out, true);
        new VRPosGenesis().runWith(plan, out);
        string memory d = vm.readFile(string.concat(out, "/deployment.json"));
        return ElectionPolicy(vm.parseJsonAddress(d, ".election"));
    }

    function _electAt(uint64 p, uint64 elapsed) private returns (uint8) {
        MockRootRecords(VRC.SEAL_REGISTRY).setClock(p, START + elapsed);
        vm.roll(vm.getBlockNumber() + 1);
        return QualityHook.run(
            IVR(_at(3)), MockRootRecords(VRC.SEAL_REGISTRY), keccak256(abi.encode(p, elapsed)), vm
        );
    }

    function test_firstComposedElectionWaitsForGenesisTime() public {
        ElectionPolicy election = _first(_input(), "-first");
        assertEq(_electAt(600, 1199), VRC.ELECT_NOT_DUE);
        assertEq(election.anchorTime(), START);
        assertEq(_electAt(600, 1200), VRC.ELECT_NO_CANDIDATE);
    }

    function test_firstComposedNativeRepairWaitsForGenesisTime() public {
        // Use the weekly plan so real governance delays can elapse before the first election.
        string memory plan = vm.replace(
            _input(),
            '"cadenceRounds":600,"cadenceSeconds":1200',
            '"cadenceRounds":302400,"cadenceSeconds":604800'
        );
        _first(plan, "-native");
        IVR vr = IVR(_at(3));
        vm.prank(_at(9));
        uint64 id =
            vr.queue(VRC.K_FEE_PARAMS, abi.encode(uint64(2000000), uint64(8), address(0xFEE)));
        MockRootRecords(VRC.SEAL_REGISTRY).setClock(VRC.DELAY_ROUNDS, START + VRC.DELAY_SECONDS);
        vr.execute(id);
        // A fault in the due service attempt cannot be retried in that block.
        assertEq(_electAt(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS), VRC.ELECT_NOT_DUE);
        vm.etch(_at(7), hex"60006000fd");
        assertEq(_electAt(302400, 604799), VRC.ELECT_NOT_DUE);
        uint8 first = _electAt(302400, 604800);
        if (first == VRC.ELECT_RESERVED) {
            assertEq(vr.health(), VRC.STALLED);
            return;
        }
        assertEq(first, VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
        // The funded failure advances both clocks, also across blocks.
        assertEq(_electAt(302400, 604800), VRC.ELECT_NOT_DUE);
        assertEq(_electAt(604800, 1209599), VRC.ELECT_NOT_DUE);
        assertEq(_electAt(604800, 1209600), VRC.ELECT_RESERVED);
    }

    function test_theProductionPlanSetsRetirementTerms() public {
        vm.setEnv("P85_PROFILE", "testnet");
        string memory out = string.concat(OUT, "-production");
        vm.createDir(out, true);
        new VRPosGenesis()
            .runWith(
                vm.replace(
                    _input(), '"pos":{"bondUnit"', '"pos":{"reportProfile":"production","bondUnit"'
                ),
                out
            );
        string memory d = vm.readFile(string.concat(out, "/deployment.json"));
        GovernanceParams policy = GovernanceParams(vm.parseJsonAddress(d, ".policy"));
        assertEq(policy.policy().timeFloor, 15 days);
        assertEq(policy.reportWindow(), 14 days + 12 hours);
        assertEq(policy.settlementMargin(), 12 hours);
        Evidence evidence = Evidence(vm.parseJsonAddress(d, ".evidence"));
        assertEq(evidence.reportWindow(), 14 days + 12 hours);
        assertEq(uint256(vm.load(address(evidence), bytes32(uint256(7)))), evidence.reportWindow());
    }
}
