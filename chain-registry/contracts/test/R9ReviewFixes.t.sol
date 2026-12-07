// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../Staking.sol";
import "../Reputation.sol";
import "../Governance.sol";
import "../CregToken.sol";
import "../Registry.sol";

/// @notice Regression tests for the pre-deploy review of 2026-12-07 (R9). Each test pins a fix
///         that was first reproduced against the unmodified contracts. The contracts are wired
///         exactly as DeploySepolia.s.sol wires them: VRF and the ZK verifier are address(0).
contract R9ReviewFixesTest is Test {
    ChainRegistry registry;
    Staking staking;
    Reputation reputation;
    Governance governance;
    CregToken cregToken;

    string constant CANONICAL = "npm:review-fix@1.0.0";
    bytes32 constant CONTENT_HASH = keccak256("review-tarball");
    string constant IPFS_CID = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";

    function setUp() public {
        address[] memory signers = new address[](1);
        signers[0] = address(this);
        governance = new Governance(signers, 1);
        cregToken = new CregToken(address(this), address(this), address(this), address(this));
        staking = new Staking(address(governance), address(cregToken));
        reputation = new Reputation(address(governance));
        registry = new ChainRegistry(
            address(staking), address(reputation), address(0), address(governance), address(0)
        );
        staking.setContracts(address(registry), address(reputation));
        reputation.setRegistry(address(registry));
    }

    function _publish(address pub, uint256 stake) internal {
        cregToken.transfer(pub, stake);
        vm.startPrank(pub);
        cregToken.approve(address(staking), stake);
        staking.stakeAsPublisher(stake);
        registry.submitPackage(CANONICAL, CONTENT_HASH, IPFS_CID);
        vm.stopPrank();
    }

    function _status() internal view returns (uint8) {
        return uint8(registry.getStatus(CANONICAL));
    }

    // ── S-01: governance can always revoke ────────────────────────────────────

    function test_S01_governanceRevokeSucceedsWhenStakeEqualsTheBond() public {
        _publish(makeAddr("pub"), staking.minPublisherStake());
        vm.prank(address(governance));
        registry.revokePackage(CANONICAL, "malicious", Staking.Severity.Critical);

        assertEq(_status(), uint8(ChainRegistry.PackageStatus.Revoked), "package revoked");
        assertEq(staking.slashPool(), staking.minPublisherStake(), "the bond was still slashed");
    }

    function test_S01_emergencyRevokeSucceedsWhenStakeEqualsTheBond() public {
        _publish(makeAddr("pub"), staking.minPublisherStake());
        vm.prank(address(governance));
        registry.emergencyRevokePackage(CANONICAL, "malicious", Staking.Severity.Critical);
        assertEq(_status(), uint8(ChainRegistry.PackageStatus.Revoked));
    }

    function test_S01_severitySlashStillAppliesWhenThereIsSpareStake() public {
        _publish(makeAddr("pub"), 2 ether);
        vm.prank(address(governance));
        registry.revokePackage(CANONICAL, "malicious", Staking.Severity.Critical);
        assertEq(_status(), uint8(ChainRegistry.PackageStatus.Revoked));
        assertGt(staking.slashPool(), staking.minPublisherStake(), "bond plus a severity slash");
    }

    // ── R-1 / R-2: only the deployer wires Reputation ─────────────────────────

    function test_R1_onlyTheDeployerCanSetTheRegistry() public {
        Reputation fresh = new Reputation(address(governance));
        assertEq(fresh.deployer(), address(this));

        vm.prank(makeAddr("attacker"));
        vm.expectRevert(bytes("Only deployer"));
        fresh.setRegistry(makeAddr("attacker"));

        fresh.setRegistry(address(registry));
        assertEq(fresh.registry(), address(registry));

        vm.expectRevert(bytes("Already set"));
        fresh.setRegistry(address(registry));
    }

    function test_R2_reputationRejectsZeroAddresses() public {
        vm.expectRevert(bytes("zero governance"));
        new Reputation(address(0));

        Reputation fresh = new Reputation(address(governance));
        vm.expectRevert(bytes("zero registry"));
        fresh.setRegistry(address(0));
    }

    // ── S-02: an unbonding validator cannot overwrite their own stake ─────────

    function test_S02_unbondingValidatorCannotReapply() public {
        address val = makeAddr("val");
        uint256 stake = staking.minValidatorStake();
        cregToken.transfer(val, stake * 2);
        vm.startPrank(val);
        cregToken.approve(address(staking), type(uint256).max);
        staking.applyToBeValidator(stake);
        vm.stopPrank();
        vm.prank(address(governance));
        staking.approveValidator(val);

        vm.prank(val);
        staking.initiateUnbonding();

        vm.prank(val);
        vm.expectRevert(Staking.AlreadyApplied.selector);
        staking.applyToBeValidator(stake);
    }

    // ── S-03: a stranger cannot spend someone else's standing allowance ───────

    function test_S03_strangerCannotPullAValidatorApplication() public {
        address victim = makeAddr("victim");
        uint256 amount = staking.minValidatorStake();
        cregToken.transfer(victim, amount);
        vm.prank(victim);
        cregToken.approve(address(staking), type(uint256).max);

        uint256 before = cregToken.balanceOf(victim);
        vm.prank(makeAddr("attacker"));
        vm.expectRevert(Staking.NotAuthorized.selector);
        staking.applyToBeValidatorWithPermit(victim, amount, 0, 0, bytes32(0), bytes32(0));
        assertEq(cregToken.balanceOf(victim), before, "victim funds untouched");

        // The account itself may still use its own allowance through the same entry point.
        vm.prank(victim);
        staking.applyToBeValidatorWithPermit(victim, amount, 0, 0, bytes32(0), bytes32(0));
        assertEq(cregToken.balanceOf(victim), before - amount);
    }

    function test_S03_strangerCannotForcePublisherStake() public {
        address victim = makeAddr("victim");
        cregToken.transfer(victim, 5 ether);
        vm.prank(victim);
        cregToken.approve(address(staking), type(uint256).max);

        vm.prank(makeAddr("attacker"));
        vm.expectRevert(Staking.NotAuthorized.selector);
        staking.stakeAsPublisherWithPermit(victim, 5 ether, 0, 0, bytes32(0), bytes32(0));
        assertEq(cregToken.balanceOf(victim), 5 ether);
    }

    // ── S-07: no externally owned account keeps power over Staking ────────────

    function test_S07_ownerIsRenouncedAfterWiring() public view {
        assertEq(staking.owner(), address(0));
    }

    function test_S07_tierSettersAreGovernanceOnly() public {
        bytes32 ns = keccak256("npm");
        vm.expectRevert(Staking.NotAuthorized.selector);
        staking.setNamespaceTier(ns, Staking.NamespaceTier.RootCritical);

        vm.expectRevert(Staking.NotAuthorized.selector);
        staking.setTierMinimumStake(Staking.NamespaceTier.RootCritical, 10 ether);

        vm.startPrank(address(governance));
        staking.setNamespaceTier(ns, Staking.NamespaceTier.RootCritical);
        staking.setTierMinimumStake(Staking.NamespaceTier.RootCritical, 10 ether);
        vm.stopPrank();
        assertEq(staking.getRequiredPublisherStake(ns), 10 ether);
    }

    function test_S07_setContractsRejectsZeroAndRenouncesOnce() public {
        Staking fresh = new Staking(address(governance), address(cregToken));

        vm.expectRevert(bytes("zero address"));
        fresh.setContracts(address(0), address(reputation));
        vm.expectRevert(bytes("zero address"));
        fresh.setContracts(address(registry), address(0));
        assertEq(fresh.owner(), address(this), "a rejected call must not renounce");

        fresh.setContracts(address(registry), address(reputation));
        assertEq(fresh.owner(), address(0));

        vm.expectRevert(bytes("Ownable: caller is not the owner"));
        fresh.setContracts(address(registry), address(reputation));
    }

    // ── S-08 / S-09: governance setters ───────────────────────────────────────

    function test_S08_minStakesMustBePositive() public {
        vm.startPrank(address(governance));
        vm.expectRevert(bytes("min stake must be positive"));
        staking.updateMinStakes(0, 1 ether);
        vm.expectRevert(bytes("min stake must be positive"));
        staking.updateMinStakes(1 ether, 0);
        staking.updateMinStakes(2 ether, 200 ether);
        vm.stopPrank();
        assertEq(staking.minPublisherStake(), 2 ether);
        assertEq(staking.minValidatorStake(), 200 ether);
    }

    function test_S09_transferGovernanceRejectsZeroAndEmits() public {
        address next = makeAddr("next-governance");
        vm.startPrank(address(governance));
        vm.expectRevert(bytes("zero governance"));
        staking.transferGovernance(address(0));

        vm.expectEmit(true, true, false, false, address(staking));
        emit Staking.GovernanceTransferred(address(governance), next);
        staking.transferGovernance(next);
        vm.stopPrank();
        assertEq(staking.governance(), next);
    }

    // ── CregToken: the deploy flow and the cap (no tests existed) ─────────────

    function test_token_initialSupplyAndCap() public view {
        assertEq(cregToken.totalSupply(), 20_000_000 ether);
        assertEq(cregToken.MAX_SUPPLY(), 42_000_000 ether);
    }

    function test_token_mintIsOwnerOnlyAndCapped() public {
        vm.prank(makeAddr("stranger"));
        vm.expectRevert(bytes("Ownable: caller is not the owner"));
        cregToken.mint(makeAddr("stranger"), 1 ether);

        cregToken.mint(address(this), 22_000_000 ether); // exactly to the cap
        assertEq(cregToken.totalSupply(), cregToken.MAX_SUPPLY());
        vm.expectRevert(bytes("CREG: exceeds max supply of 42,000,000"));
        cregToken.mint(address(this), 1);
    }

    function test_token_handoffLeavesGovernanceAsTheOnlyMinter() public {
        CregToken t = new CregToken(address(this), address(this), address(this), address(this));
        t.transferOwnership(address(governance));
        assertEq(t.owner(), address(governance));

        vm.expectRevert(bytes("Ownable: caller is not the owner"));
        t.mint(address(this), 1 ether); // the deployer can no longer mint

        vm.expectRevert(bytes("Ownable: new owner is the zero address"));
        vm.prank(address(governance));
        t.transferOwnership(address(0));
    }
}
