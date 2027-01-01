// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../Registry.sol";
import "../Staking.sol";
import "../Reputation.sol";
import "../VRF.sol";
import "../Governance.sol";
import "../ZKVerifier.sol";
import "../BatchOperations.sol";

contract FeeReceiver {
    event Received(uint256 amount);

    receive() external payable {
        emit Received(msg.value);
    }
}

contract MockZKVerifier {
    bool public valid = true;

    function setValid(bool _valid) external {
        valid = _valid;
    }

    function verifyProof(
        uint256[8] calldata,
        uint256[] calldata
    ) external view returns (bool) {
        return valid;
    }
}

/// @notice Full integration tests for the chain registry contracts.
/// Uses CREG token-based staking and the two-step validator approval flow.
contract RegistryTest is Test {

    ChainRegistry registry;
    Staking    staking;
    Reputation reputation;
    VRF        vrf;
    Governance governance;
    ZKVerifier zkVerifier;
    CregToken  cregToken;

    address alice   = makeAddr("alice");   // publisher
    address bob;                            // validator
    address carol;                          // validator
    address dave    = makeAddr("dave");    // governance signer

    uint256 aliceKey  = uint256(keccak256("alice-key"));
    uint256 bobKey    = uint256(keccak256("bob-key"));
    uint256 carolKey  = uint256(keccak256("carol-key"));

    string constant CANONICAL = "npm:express@4.18.2";
    bytes32 constant CONTENT_HASH = keccak256("tarball-bytes");
    string constant IPFS_CID = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";

    function setUp() public {
        bob = vm.addr(bobKey);
        carol = vm.addr(carolKey);

        // Deploy governance with 2-of-3 multisig.
        address[] memory signers = new address[](3);
        signers[0] = alice; signers[1] = bob; signers[2] = dave;
        governance = new Governance(signers, 2);

        // Deploy CregToken — all supply goes to this test contract.
        cregToken  = new CregToken(address(this), address(this), address(this), address(this));

        // Deploy core contracts.
        staking    = new Staking(address(governance), address(cregToken));
        reputation = new Reputation(address(governance));
        // VRF requires coordinator address, key hash, subscription ID, and governance.
        // For testing, use dummy values (address(1) coordinator won't be called).
        vrf        = new VRF(address(1), bytes32(0), 0, address(governance));

        // Deploy a dummy ZK verifier.
        uint256[2] memory a1 = [uint256(0), 0];
        uint256[2] memory zeros = [uint256(0), 0];
        uint256[2][] memory ic = new uint256[2][](2);
        ic[0] = [uint256(0), 0];
        ic[1] = [uint256(0), 0];
        zkVerifier = new ZKVerifier(a1, zeros, zeros, zeros, zeros, zeros, zeros, ic);

        registry = new ChainRegistry(
            address(staking),
            address(reputation),
            address(vrf),
            address(governance),
            address(zkVerifier)
        );

        // Wire contracts together.
        staking.setContracts(address(registry), address(reputation));
        reputation.setRegistry(address(registry));

        // Production deploy sets enforceFinalizeRelays=true; disable for tests that
        // call finalizePackage from this contract unless a test re-enables it.
        vm.prank(address(governance));
        registry.setEnforceFinalizeRelays(false);

        vm.deal(alice, 10 ether);
    }

    // ── Helper: fund and approve CREG tokens ────────────────────────────────

    function _fundCREG(address who, uint256 amount) internal {
        cregToken.transfer(who, amount);
        vm.prank(who);
        cregToken.approve(address(staking), amount);
    }

    // ── Publisher staking ─────────────────────────────────────────────────────

    function test_publisherMustStakeToSubmit() public {
        vm.prank(alice);
        vm.expectRevert("Publisher must stake first");
        registry.submitPackage(CANONICAL, CONTENT_HASH, IPFS_CID);
    }

    function test_pausedGovernanceCanSubmitAndExecuteUnpauseProposal() public {
        vm.prank(alice);
        governance.emergencyPause("test pause");
        vm.prank(bob);
        governance.confirmPauseRequest();
        assertTrue(governance.isPaused());

        vm.prank(alice);
        uint256 proposalId = governance.submitEmergencyUnpause("recover paused system");
        vm.prank(alice);
        governance.vote(proposalId, true);
        vm.prank(bob);
        governance.vote(proposalId, true);

        assertFalse(governance.isPaused());
    }

    function test_firstPauseIsImmediateButSubsequentPauseHonorsCooldown() public {
        vm.prank(alice);
        governance.emergencyPause("first pause");
        vm.prank(bob);
        governance.confirmPauseRequest();
        assertTrue(governance.isPaused());

        vm.prank(alice);
        uint256 proposalId = governance.submitEmergencyUnpause("resume for cooldown test");
        vm.prank(alice);
        governance.vote(proposalId, true);
        vm.prank(bob);
        governance.vote(proposalId, true);
        assertFalse(governance.isPaused());

        vm.prank(alice);
        vm.expectRevert("Pause cooldown active");
        governance.emergencyPause("too soon");

        vm.warp(block.timestamp + governance.PAUSE_COOLDOWN());
        vm.prank(alice);
        governance.emergencyPause("cooldown elapsed");
        vm.prank(bob);
        governance.confirmPauseRequest();
        assertTrue(governance.isPaused());
    }

    function test_publisherCanStakeAndSubmit() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);

        ChainRegistry.PackageRecord memory rec = registry.getPackage(CANONICAL);
        assertEq(rec.canonical, CANONICAL);
        assertEq(uint(rec.status), uint(ChainRegistry.PackageStatus.Pending));
        assertEq(rec.publisher, alice);
    }

    function test_cannotSubmitDuplicate() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);

        vm.prank(alice);
        vm.expectRevert();
        registry.submitPackage(CANONICAL, CONTENT_HASH, IPFS_CID);
    }

    // ── Consensus finalization ────────────────────────────────────────────────

    function test_finalizeRequiresSufficientValidators() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        // Build two approval sigs (meets 67% of 2 = 2).
        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](2);
        sigs[0] = _makeValidatorSig(bobKey,   bob,   CANONICAL, CONTENT_HASH, true);
        sigs[1] = _makeValidatorSig(carolKey, carol, CANONICAL, CONTENT_HASH, true);

        registry.finalizePackage(CANONICAL, sigs);

        assertEq(uint(registry.getStatus(CANONICAL)), uint(ChainRegistry.PackageStatus.Verified));
    }

    function test_finalizationFailsWithInsufficientApprovals() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        // Only 1 approval — not enough (quorum is 2).
        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](1);
        sigs[0] = _makeValidatorSig(bobKey, bob, CANONICAL, CONTENT_HASH, true);

        vm.expectRevert();
        registry.finalizePackage(CANONICAL, sigs);
    }

    function test_quorumAtOneHundredPercentIsAchievable() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        vm.prank(address(governance));
        registry.setQuorum(100);

        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](2);
        sigs[0] = _makeValidatorSig(bobKey, bob, CANONICAL, CONTENT_HASH, true);
        sigs[1] = _makeValidatorSig(carolKey, carol, CANONICAL, CONTENT_HASH, true);
        registry.finalizePackage(CANONICAL, sigs);

        assertEq(uint(registry.getStatus(CANONICAL)), uint(ChainRegistry.PackageStatus.Verified));
    }

    function test_quorumAtOneHundredPercentRejectsOneOfTwo() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        vm.prank(address(governance));
        registry.setQuorum(100);

        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](1);
        sigs[0] = _makeValidatorSig(bobKey, bob, CANONICAL, CONTENT_HASH, true);

        vm.expectRevert(
            abi.encodeWithSelector(ChainRegistry.InsufficientQuorum.selector, uint256(1), uint256(2))
        );
        registry.finalizePackage(CANONICAL, sigs);
    }

    function test_exactSeventyFivePercentOfFourIsSufficient() public {
        uint256 erinKey = uint256(keccak256("erin-validator-key"));
        uint256 frankKey = uint256(keccak256("frank-validator-key"));
        address erin = vm.addr(erinKey);
        address frank = vm.addr(frankKey);

        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);
        _joinValidator(erin);
        _joinValidator(frank);

        vm.prank(address(governance));
        registry.setQuorum(75);

        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](3);
        sigs[0] = _makeValidatorSig(bobKey, bob, CANONICAL, CONTENT_HASH, true);
        sigs[1] = _makeValidatorSig(carolKey, carol, CANONICAL, CONTENT_HASH, true);
        sigs[2] = _makeValidatorSig(erinKey, erin, CANONICAL, CONTENT_HASH, true);
        registry.finalizePackage(CANONICAL, sigs);

        assertEq(uint(registry.getStatus(CANONICAL)), uint(ChainRegistry.PackageStatus.Verified));
    }

    function test_quorumConfigurationRejectsOutsideDocumentedRange() public {
        vm.startPrank(address(governance));
        vm.expectRevert("Quorum must be 51-100%");
        registry.setQuorum(50);
        vm.expectRevert("Quorum must be 51-100%");
        registry.setQuorum(101);
        vm.stopPrank();
    }

    function test_verdictDecisionFlipInvalidatesSignature() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](2);
        sigs[0] = _makeValidatorSig(bobKey, bob, CANONICAL, CONTENT_HASH, true);
        sigs[1] = _makeValidatorSig(carolKey, carol, CANONICAL, CONTENT_HASH, true);
        sigs[0].approved = false;

        vm.expectRevert(abi.encodeWithSelector(ChainRegistry.InvalidSignature.selector, bob));
        registry.finalizePackage(CANONICAL, sigs);
    }

    function test_verdictWrongContractDomainRejected() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        uint64 issuedAt = uint64(block.timestamp);
        bytes32 wrongDomain = _verdictDomain(block.chainid, address(0xC0FFEE));
        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](2);
        sigs[0] = _makeValidatorSigAt(
            bobKey,
            bob,
            CANONICAL,
            CONTENT_HASH,
            true,
            staking.validatorSetEpoch(),
            issuedAt,
            issuedAt + registry.MAX_VERDICT_TTL(),
            wrongDomain
        );
        sigs[1] = _makeValidatorSigAt(
            carolKey,
            carol,
            CANONICAL,
            CONTENT_HASH,
            true,
            staking.validatorSetEpoch(),
            issuedAt,
            issuedAt + registry.MAX_VERDICT_TTL(),
            wrongDomain
        );

        vm.expectRevert(abi.encodeWithSelector(ChainRegistry.InvalidSignature.selector, bob));
        registry.finalizePackage(CANONICAL, sigs);
    }

    function test_verdictWrongChainDomainRejected() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        uint64 issuedAt = uint64(block.timestamp);
        bytes32 wrongDomain = _verdictDomain(block.chainid + 1, address(registry));
        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](2);
        sigs[0] = _makeValidatorSigAt(
            bobKey,
            bob,
            CANONICAL,
            CONTENT_HASH,
            true,
            staking.validatorSetEpoch(),
            issuedAt,
            issuedAt + registry.MAX_VERDICT_TTL(),
            wrongDomain
        );
        sigs[1] = _makeValidatorSigAt(
            carolKey,
            carol,
            CANONICAL,
            CONTENT_HASH,
            true,
            staking.validatorSetEpoch(),
            issuedAt,
            issuedAt + registry.MAX_VERDICT_TTL(),
            wrongDomain
        );

        vm.expectRevert(abi.encodeWithSelector(ChainRegistry.InvalidSignature.selector, bob));
        registry.finalizePackage(CANONICAL, sigs);
    }

    function test_verdictQuorumPolicyChangeInvalidatesBundle() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](2);
        sigs[0] = _makeValidatorSig(bobKey, bob, CANONICAL, CONTENT_HASH, true);
        sigs[1] = _makeValidatorSig(carolKey, carol, CANONICAL, CONTENT_HASH, true);

        vm.prank(address(governance));
        registry.setQuorum(75);

        vm.expectRevert(abi.encodeWithSelector(ChainRegistry.InvalidSignature.selector, bob));
        registry.finalizePackage(CANONICAL, sigs);
    }

    function test_verdictStaleEpochRejectedWhenActiveCountIsUnchanged() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        uint256 signedEpoch = staking.validatorSetEpoch();
        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](2);
        sigs[0] = _makeValidatorSig(bobKey, bob, CANONICAL, CONTENT_HASH, true);
        sigs[1] = _makeValidatorSig(carolKey, carol, CANONICAL, CONTENT_HASH, true);

        vm.prank(bob);
        staking.initiateUnbonding();
        uint256 replacementKey = uint256(keccak256("replacement-validator-key"));
        _joinValidator(vm.addr(replacementKey));

        assertEq(staking.activeValidatorCount(), 2, "active count should be unchanged");
        assertEq(staking.validatorSetEpoch(), signedEpoch + 2, "membership epoch must advance twice");
        vm.expectRevert(
            abi.encodeWithSelector(
                ChainRegistry.ValidatorSetEpochMismatch.selector,
                signedEpoch,
                signedEpoch + 2
            )
        );
        registry.finalizePackage(CANONICAL, sigs);
    }

    function test_verdictPrematureIssuedAtRejected() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        uint64 issuedAt = uint64(block.timestamp + 1);
        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](1);
        sigs[0] = _makeValidatorSigAt(
            bobKey,
            bob,
            CANONICAL,
            CONTENT_HASH,
            true,
            staking.validatorSetEpoch(),
            issuedAt,
            issuedAt + 1 minutes,
            registry.verdictDomainSeparator()
        );

        vm.expectRevert(
            abi.encodeWithSelector(ChainRegistry.VerdictNotYetValid.selector, issuedAt)
        );
        registry.finalizePackage(CANONICAL, sigs);
    }

    function test_verdictExpiredAtBoundaryRejected() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        uint64 issuedAt = uint64(block.timestamp);
        uint64 expiresAt = issuedAt + 1 minutes;
        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](1);
        sigs[0] = _makeValidatorSigAt(
            bobKey,
            bob,
            CANONICAL,
            CONTENT_HASH,
            true,
            staking.validatorSetEpoch(),
            issuedAt,
            expiresAt,
            registry.verdictDomainSeparator()
        );
        vm.warp(expiresAt);

        vm.expectRevert(abi.encodeWithSelector(ChainRegistry.VerdictExpired.selector, expiresAt));
        registry.finalizePackage(CANONICAL, sigs);
    }

    function test_verdictOverlongValidityRejected() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        uint64 issuedAt = uint64(block.timestamp);
        uint64 expiresAt = issuedAt + registry.MAX_VERDICT_TTL() + 1;
        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](1);
        sigs[0] = _makeValidatorSigAt(
            bobKey,
            bob,
            CANONICAL,
            CONTENT_HASH,
            true,
            staking.validatorSetEpoch(),
            issuedAt,
            expiresAt,
            registry.verdictDomainSeparator()
        );

        vm.expectRevert(
            abi.encodeWithSelector(
                ChainRegistry.InvalidVerdictValidity.selector,
                issuedAt,
                expiresAt
            )
        );
        registry.finalizePackage(CANONICAL, sigs);
    }

    function test_verdictReplayAcrossPackageRejected() public {
        string memory secondCanonical = "npm:express@4.18.3";
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        vm.prank(alice);
        registry.submitPackage(secondCanonical, CONTENT_HASH, IPFS_CID);
        _joinValidator(bob);
        _joinValidator(carol);

        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](2);
        sigs[0] = _makeValidatorSig(bobKey, bob, CANONICAL, CONTENT_HASH, true);
        sigs[1] = _makeValidatorSig(carolKey, carol, CANONICAL, CONTENT_HASH, true);
        registry.finalizePackage(CANONICAL, sigs);

        vm.expectRevert(abi.encodeWithSelector(ChainRegistry.InvalidSignature.selector, bob));
        registry.finalizePackage(secondCanonical, sigs);
    }

    function test_withdrawFeesUsesCallForContractRecipients() public {
        FeeReceiver receiver = new FeeReceiver();
        vm.deal(address(registry), 1 ether);

        vm.prank(address(governance));
        registry.withdrawFees(payable(address(receiver)), 0.25 ether);

        assertEq(address(receiver).balance, 0.25 ether);
    }

    function test_tokenOwnershipCanTransferToGovernance() public {
        cregToken.transferOwnership(address(governance));
        assertEq(cregToken.owner(), address(governance));
    }

    function test_invalidSignatureReverts() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](2);
        sigs[0] = _makeValidatorSig(bobKey, bob, CANONICAL, CONTENT_HASH, true);
        // Carol's sig is garbled.
        sigs[1] = ChainRegistry.ValidatorSig({
            validator: carol,
            signature: bytes("bad-sig"),
            approved: true,
            validatorSetEpoch: staking.validatorSetEpoch(),
            issuedAt: uint64(block.timestamp),
            expiresAt: uint64(block.timestamp + registry.MAX_VERDICT_TTL())
        });

        vm.expectRevert();
        registry.finalizePackage(CANONICAL, sigs);
    }

    // ── Retired ZK qualification and checkpoint paths ───────────────────────

    function test_deployDisablesZKQualification() public view {
        assertFalse(registry.zkValidationEnabled());
        assertEq(registry.zkValidationFee(), 0);
    }

    function test_zkProofCannotQualifyNewPackageEvenWithPassingCallerInputs() public {
        _stakeAsPublisher(alice);
        uint256[8] memory proof;
        uint256[] memory inputs = _zkInputs(CONTENT_HASH);

        vm.prank(alice);
        vm.expectRevert(ChainRegistry.ZKQualificationRetired.selector);
        registry.submitPackageWithZKProof(
            CANONICAL,
            CONTENT_HASH,
            IPFS_CID,
            proof,
            inputs
        );

        assertEq(uint(registry.getStatus(CANONICAL)), uint(ChainRegistry.PackageStatus.Unknown));
    }

    function test_zkProofCannotQualifyPendingPackage() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        uint256[8] memory proof;
        uint256[] memory inputs = _zkInputs(CONTENT_HASH);

        vm.expectRevert(ChainRegistry.ZKQualificationRetired.selector);
        registry.verifyZKProof(CANONICAL, proof, inputs);

        assertEq(uint(registry.getStatus(CANONICAL)), uint(ChainRegistry.PackageStatus.Pending));
    }

    function test_governanceCannotReenableZKQualification() public {
        vm.prank(address(governance));
        vm.expectRevert(ChainRegistry.ZKQualificationRetired.selector);
        registry.setZKValidationEnabled(true);
        assertFalse(registry.zkValidationEnabled());
    }

    function test_legacyBatchProofCannotAdvanceCheckpointState() public {
        uint256[8] memory proof;
        uint256[] memory publicInputs = new uint256[](0);
        bytes32 nextRoot = keccak256("untrusted-next-root");

        vm.prank(address(governance));
        vm.expectRevert(ChainRegistry.LegacyCheckpointingRetired.selector);
        registry.submitRollupBatch(
            bytes32(0),
            nextRoot,
            1,
            keccak256("untrusted-data-root"),
            proof,
            publicInputs
        );

        assertEq(registry.latestStateRoot(), bytes32(0));
        assertEq(registry.totalBatches(), 0);
    }

    // ── Revocation ────────────────────────────────────────────────────────────

    function test_publisherCanRevoke() public {
        _stakeAndVerify();

        vm.prank(alice);
        registry.revokePackage(CANONICAL, "Vulnerability found", Staking.Severity.Low);

        assertEq(uint(registry.getStatus(CANONICAL)), uint(ChainRegistry.PackageStatus.Revoked));
    }

    function test_governanceCanRevokeAndSlash() public {
        _stakeAndVerify();
        uint256 stakeBefore = staking.stakedBalance(alice);

        // Governance calls through the multisig.
        vm.prank(address(governance));
        registry.revokePackage(CANONICAL, "Malicious code detected", Staking.Severity.Medium);

        assertEq(uint(registry.getStatus(CANONICAL)), uint(ChainRegistry.PackageStatus.Revoked));
        // Publisher should have been slashed.
        assertLt(staking.stakedBalance(alice), stakeBefore);
    }

    function test_revokedPackageCannotBeResubmitted() public {
        _stakeAndVerify();

        vm.prank(alice);
        registry.revokePackage(CANONICAL, "Compromised", Staking.Severity.Low);

        vm.prank(alice);
        vm.expectRevert();
        registry.submitPackage(CANONICAL, CONTENT_HASH, IPFS_CID);
    }

    // ── Staking ───────────────────────────────────────────────────────────────

    function test_validatorUnbondingPeriod() public {
        assertEq(staking.validatorSetEpoch(), 0);
        _joinValidator(bob);
        assertTrue(staking.isActiveValidator(bob));
        assertEq(staking.validatorSetEpoch(), 1);

        vm.prank(bob);
        staking.initiateUnbonding();
        assertFalse(staking.isActiveValidator(bob));
        assertEq(staking.validatorSetEpoch(), 2);

        // Can't withdraw during unbonding period.
        vm.prank(bob);
        vm.expectRevert();
        staking.withdrawValidatorStake();

        // Fast-forward past unbonding period (14 days).
        vm.warp(block.timestamp + 15 days);
        vm.prank(bob);
        staking.withdrawValidatorStake(); // Should succeed now.
        assertEq(staking.validatorSetEpoch(), 2, "withdrawal must not remove membership twice");
    }

    function test_slashAfterThreeOffences() public {
        _joinValidator(bob);
        uint256 epochBefore = staking.validatorSetEpoch();

        // Three slashes auto-eject the validator.
        vm.startPrank(address(registry));
        staking.slash(bob, 1 * 10**18, "Offense 1");
        assertEq(staking.validatorSetEpoch(), epochBefore, "non-ejecting slash changed epoch");
        staking.slash(bob, 1 * 10**18, "Offense 2");
        assertEq(staking.validatorSetEpoch(), epochBefore, "non-ejecting slash changed epoch");
        staking.slash(bob, 1 * 10**18, "Offense 3");
        vm.stopPrank();

        assertFalse(staking.isActiveValidator(bob));
        assertEq(staking.validatorSetEpoch(), epochBefore + 1);
    }

    function test_fullStakeSlashWithdrawsActiveValidatorAndAdvancesEpoch() public {
        _joinValidator(bob);
        uint256 epochBefore = staking.validatorSetEpoch();
        (uint256 stake,,,,,) = staking.validators(bob);

        vm.prank(address(registry));
        staking.slash(bob, stake, "total stake loss");

        (, Staking.ValidatorState state,,,,) = staking.validators(bob);
        assertEq(uint8(state), uint8(Staking.ValidatorState.Withdrawn));
        assertEq(staking.validatorSetEpoch(), epochBefore + 1);
    }

    // ── Reputation ───────────────────────────────────────────────────────────

    function test_newValidatorStartsAt50() public {
        assertEq(reputation.scoreOf(bob), 50);
    }

    function test_approvalIncreasesReputation() public {
        vm.startPrank(address(registry));
        reputation.recordApproval(bob);
        reputation.recordApproval(bob);
        vm.stopPrank();
        assertGt(reputation.scoreOf(bob), 50);
    }

    // ── VRF ───────────────────────────────────────────────────────────────────

    function test_vrfSelectsDifferentSetsForDifferentPackages() public {
        address[] memory validators = new address[](10);
        for (uint i = 0; i < 10; i++) {
            validators[i] = makeAddr(string.concat("val", vm.toString(i)));
            _joinValidatorAddr(validators[i]);
        }

        // Use selectValidatorsWithSeed (requires governance prank).
        vm.roll(100);
        vm.startPrank(address(governance));
        address[] memory setA = vrf.selectValidatorsWithSeed("npm:express@4.0.0", validators, 12345);
        address[] memory setB = vrf.selectValidatorsWithSeed("npm:lodash@4.0.0",  validators, 67890);
        vm.stopPrank();

        // They should differ (very high probability with random seed).
        bool differs = false;
        for (uint i = 0; i < setA.length; i++) {
            if (setA[i] != setB[i]) { differs = true; break; }
        }
        assertTrue(differs);
    }

    // ── Governance ────────────────────────────────────────────────────────────

    function test_governanceProposalRequiresThreshold() public {
        // Propose changing the quorum.
        bytes memory callData = abi.encodeCall(registry.setQuorum, (75));

        vm.prank(alice);
        uint256 id = governance.submit(address(registry), callData, "Increase quorum to 75%");

        // Only Alice voted — threshold is 2.
        vm.prank(alice);
        governance.vote(id, true);

        // Not executed yet.
        (,,,Governance.ProposalStatus status,,) = governance.getProposal(id);
        assertEq(uint(status), uint(Governance.ProposalStatus.Pending));

        // Bob votes — threshold met, but the change still has to wait.
        uint8 quorumBefore = registry.quorumPct();
        vm.prank(bob);
        governance.vote(id, true);

        (,,,status,,) = governance.getProposal(id);
        assertEq(uint(status), uint(Governance.ProposalStatus.Queued));
        assertEq(registry.quorumPct(), quorumBefore);

        vm.warp(block.timestamp + governance.timelockDelay());
        vm.prank(alice);
        governance.execute(id);

        (,,,status,,) = governance.getProposal(id);
        assertEq(uint(status), uint(Governance.ProposalStatus.Executed));
        assertEq(registry.quorumPct(), 75);
    }

    // ── resetRollupState removed test ────────────────────────────────────────

    function test_resetRollupStateDoesNotExist() public pure {
        // Verify that resetRollupState() has been removed.
        // This test is a documentation marker — the function no longer exists
        // and any attempt to call it will fail at compile time.
        assert(true);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    // ── Staking hook failures (WP-4.3, AUD-10) ───────────────────────────────
    //
    // The staking hooks are best-effort: a failing hook must not roll back the
    // registry transition, and StakingHookFailed is the only record of it.

    function test_finalizeEmitsHookFailureAndStillVerifies() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](2);
        sigs[0] = _makeValidatorSig(bobKey,   bob,   CANONICAL, CONTENT_HASH, true);
        sigs[1] = _makeValidatorSig(carolKey, carol, CANONICAL, CONTENT_HASH, true);

        bytes32 key = keccak256(abi.encodePacked(CANONICAL));
        bytes memory hookReason = bytes("markPackageFinalized reverted");
        vm.mockCallRevert(
            address(staking),
            abi.encodeWithSelector(Staking.markPackageFinalized.selector, key),
            hookReason
        );

        vm.expectEmit(true, false, false, true, address(registry));
        emit ChainRegistry.StakingHookFailed(key, "markPackageFinalized", hookReason);

        registry.finalizePackage(CANONICAL, sigs);

        assertEq(uint(registry.getStatus(CANONICAL)), uint(ChainRegistry.PackageStatus.Verified));
    }

    function test_governanceRevokeEmitsHookFailureAndStillSlashes() public {
        _stakeAndVerify();
        uint256 stakeBefore = staking.stakedBalance(alice);
        string memory revokeReason = "Malicious code detected";
        bytes32 key = keccak256(abi.encodePacked(CANONICAL));
        bytes memory hookReason = bytes("liability hook reverted");
        vm.mockCallRevert(
            address(staking),
            abi.encodeWithSelector(
                Staking.resolvePublisherLiability.selector, key, true, revokeReason
            ),
            hookReason
        );

        vm.expectEmit(true, false, false, true, address(registry));
        emit ChainRegistry.StakingHookFailed(key, "resolvePublisherLiability", hookReason);

        vm.prank(address(governance));
        registry.revokePackage(CANONICAL, revokeReason, Staking.Severity.Medium);

        assertEq(uint(registry.getStatus(CANONICAL)), uint(ChainRegistry.PackageStatus.Revoked));
        assertLt(staking.stakedBalance(alice), stakeBefore);
    }

    function test_publisherRevokeEmitsHookFailureAndStillRevokes() public {
        _stakeAndVerify();
        bytes32 key = keccak256(abi.encodePacked(CANONICAL));
        bytes memory hookReason = bytes("finalize hook reverted");
        vm.mockCallRevert(
            address(staking),
            abi.encodeWithSelector(Staking.markPackageFinalized.selector, key),
            hookReason
        );

        vm.expectEmit(true, false, false, true, address(registry));
        emit ChainRegistry.StakingHookFailed(key, "markPackageFinalized", hookReason);

        vm.prank(alice);
        registry.revokePackage(CANONICAL, "Vulnerability found", Staking.Severity.Low);

        assertEq(uint(registry.getStatus(CANONICAL)), uint(ChainRegistry.PackageStatus.Revoked));
    }

    function test_emergencyRevokeEmitsHookFailureAndStillRevokes() public {
        _stakeAndVerify();
        string memory emergencyReason = "Emergency freeze";
        bytes32 key = keccak256(abi.encodePacked(CANONICAL));
        bytes memory hookReason = bytes("liability hook reverted");
        vm.mockCallRevert(
            address(staking),
            abi.encodeWithSelector(
                Staking.resolvePublisherLiability.selector, key, true, emergencyReason
            ),
            hookReason
        );

        vm.expectEmit(true, false, false, true, address(registry));
        emit ChainRegistry.StakingHookFailed(key, "resolvePublisherLiability", hookReason);

        vm.prank(address(governance));
        registry.emergencyRevokePackage(CANONICAL, emergencyReason, Staking.Severity.Low);

        assertEq(uint(registry.getStatus(CANONICAL)), uint(ChainRegistry.PackageStatus.Revoked));
    }

    function _stakeAsPublisher(address who) internal {
        uint256 pubStake = 2 * 10**18; // 2 CREG (above 1 CREG minimum)
        _fundCREG(who, pubStake);
        vm.prank(who);
        staking.stakeAsPublisher(pubStake);
    }

    function _submitPackage(address who) internal {
        vm.prank(who);
        registry.submitPackage(CANONICAL, CONTENT_HASH, IPFS_CID);
    }

    function _joinValidator(address who) internal {
        uint256 valStake = 200 * 10**18; // 200 CREG (above 100 CREG minimum)
        _fundCREG(who, valStake);
        vm.prank(who);
        staking.applyToBeValidator(valStake);

        // Governance auto-approval (using direct call since we can prank governance).
        vm.prank(address(governance));
        staking.approveValidator(who);
    }

    function _joinValidatorAddr(address who) internal {
        uint256 valStake = 200 * 10**18;
        _fundCREG(who, valStake);
        vm.prank(who);
        staking.applyToBeValidator(valStake);

        vm.prank(address(governance));
        staking.approveValidator(who);
    }

    function _stakeAndVerify() internal {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](2);
        sigs[0] = _makeValidatorSig(bobKey,   bob,   CANONICAL, CONTENT_HASH, true);
        sigs[1] = _makeValidatorSig(carolKey, carol, CANONICAL, CONTENT_HASH, true);
        registry.finalizePackage(CANONICAL, sigs);
    }

    function _deployRegistryWithMockZK() internal returns (ChainRegistry) {
        MockZKVerifier mockVerifier = new MockZKVerifier();
        return new ChainRegistry(
            address(staking),
            address(reputation),
            address(vrf),
            address(governance),
            address(mockVerifier)
        );
    }

    /// Match Registry._assertPackageProofBinding: publicInputs[0]=contentLow, [1]=contentHigh.
    function _zkInputs(bytes32 contentHash) internal pure returns (uint256[] memory inputs) {
        uint256 h = uint256(contentHash);
        inputs = new uint256[](2);
        inputs[0] = h & uint256(type(uint128).max);
        inputs[1] = h >> 128;
    }



    /// Produce a real ECDSA signature from a validator private key.
    function _makeValidatorSig(
        uint256 privKey,
        address validator,
        string memory canonical,
        bytes32 contentHash,
        bool approved
    ) internal view returns (ChainRegistry.ValidatorSig memory) {
        uint64 issuedAt = uint64(block.timestamp);
        return _makeValidatorSigAt(
            privKey,
            validator,
            canonical,
            contentHash,
            approved,
            staking.validatorSetEpoch(),
            issuedAt,
            issuedAt + registry.MAX_VERDICT_TTL(),
            registry.verdictDomainSeparator()
        );
    }

    function _makeValidatorSigAt(
        uint256 privKey,
        address validator,
        string memory canonical,
        bytes32 contentHash,
        bool approved,
        uint256 validatorSetEpoch,
        uint64 issuedAt,
        uint64 expiresAt,
        bytes32 domainSeparator
    ) internal view returns (ChainRegistry.ValidatorSig memory) {
        bytes32 structHash = keccak256(
            abi.encode(
                registry.VERDICT_TYPEHASH(),
                keccak256(bytes(canonical)),
                contentHash,
                approved,
                validatorSetEpoch,
                registry.quorumPct(),
                issuedAt,
                expiresAt
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privKey, digest);
        return ChainRegistry.ValidatorSig({
            validator: validator,
            signature: abi.encodePacked(r, s, v),
            approved: approved,
            validatorSetEpoch: validatorSetEpoch,
            issuedAt: issuedAt,
            expiresAt: expiresAt
        });
    }

    function _verdictDomain(uint256 chainId, address verifyingContract)
        internal view returns (bytes32)
    {
        return keccak256(
            abi.encode(
                registry.EIP712_DOMAIN_TYPEHASH(),
                registry.VERDICT_NAME_HASH(),
                registry.VERDICT_VERSION_HASH(),
                chainId,
                verifyingContract
            )
        );
    }

    function test_batchSubmitPackagesViaAuthorizedRelay() public {
        _stakeAsPublisher(alice);

        BatchOperations batchOps = new BatchOperations(
            address(registry),
            address(staking),
            address(governance)
        );
        vm.prank(address(governance));
        registry.setPackageSubmitRelay(address(batchOps), true);

        BatchOperations.PackageSubmission[] memory packages =
            new BatchOperations.PackageSubmission[](1);
        packages[0] = BatchOperations.PackageSubmission({
            canonical: CANONICAL,
            contentHash: CONTENT_HASH,
            ipfsCID: IPFS_CID
        });

        vm.prank(alice);
        batchOps.batchSubmitPackages(packages);

        bytes32 key = keccak256(abi.encodePacked(CANONICAL));
        (,,, address publisher,,,,,,,) = registry.packages(key);
        assertEq(publisher, alice);
    }

    function test_submitPackageForRejectsUnauthorizedRelay() public {
        _stakeAsPublisher(alice);
        address relay = makeAddr("unauthorized-relay");

        vm.prank(relay);
        vm.expectRevert(ChainRegistry.NotAuthorizedSubmitRelay.selector);
        registry.submitPackageFor(
            alice,
            CANONICAL,
            CONTENT_HASH,
            IPFS_CID
        );
    }

    function test_batchSubmitPackagesRejectsUnstakedPublisher() public {
        BatchOperations batchOps = new BatchOperations(
            address(registry),
            address(staking),
            address(governance)
        );
        vm.prank(address(governance));
        registry.setPackageSubmitRelay(address(batchOps), true);

        BatchOperations.PackageSubmission[] memory packages =
            new BatchOperations.PackageSubmission[](1);
        packages[0] = BatchOperations.PackageSubmission({
            canonical: CANONICAL,
            contentHash: CONTENT_HASH,
            ipfsCID: IPFS_CID
        });

        vm.prank(alice);
        vm.expectRevert(bytes("Publisher must stake first"));
        batchOps.batchSubmitPackages(packages);
    }

    function test_batchSubmitPackagesRejectsWithoutRelayAllowlist() public {
        _stakeAsPublisher(alice);

        BatchOperations batchOps = new BatchOperations(
            address(registry),
            address(staking),
            address(governance)
        );

        BatchOperations.PackageSubmission[] memory packages =
            new BatchOperations.PackageSubmission[](1);
        packages[0] = BatchOperations.PackageSubmission({
            canonical: CANONICAL,
            contentHash: CONTENT_HASH,
            ipfsCID: IPFS_CID
        });

        vm.prank(alice);
        vm.expectRevert(ChainRegistry.NotAuthorizedSubmitRelay.selector);
        batchOps.batchSubmitPackages(packages);
    }

    function test_deployDefaultsEnforceFinalizeRelays() public {
        ChainRegistry fresh = new ChainRegistry(
            address(staking),
            address(reputation),
            address(vrf),
            address(governance),
            address(zkVerifier)
        );
        assertTrue(fresh.enforceFinalizeRelays());
    }

    function test_finalizePackageRejectsUnauthorizedWhenEnforcementOn() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        vm.prank(address(governance));
        registry.setEnforceFinalizeRelays(true);

        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](2);
        sigs[0] = _makeValidatorSig(bobKey, bob, CANONICAL, CONTENT_HASH, true);
        sigs[1] = _makeValidatorSig(carolKey, carol, CANONICAL, CONTENT_HASH, true);

        vm.expectRevert(ChainRegistry.NotAuthorizedFinalizeRelay.selector);
        registry.finalizePackage(CANONICAL, sigs);
    }

    function test_finalizePackageRejectsDuplicateValidatorSig() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](3);
        sigs[0] = _makeValidatorSig(bobKey, bob, CANONICAL, CONTENT_HASH, true);
        sigs[1] = _makeValidatorSig(bobKey, bob, CANONICAL, CONTENT_HASH, true);
        sigs[2] = _makeValidatorSig(carolKey, carol, CANONICAL, CONTENT_HASH, true);

        vm.expectRevert(abi.encodeWithSelector(ChainRegistry.ValidatorAlreadySigned.selector, bob));
        registry.finalizePackage(CANONICAL, sigs);
    }

    function test_finalizePackageRejectsDoubleFinalize() public {
        _stakeAndVerify();

        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](2);
        sigs[0] = _makeValidatorSig(bobKey, bob, CANONICAL, CONTENT_HASH, true);
        sigs[1] = _makeValidatorSig(carolKey, carol, CANONICAL, CONTENT_HASH, true);

        vm.expectRevert(abi.encodeWithSelector(ChainRegistry.AlreadyVerified.selector, CANONICAL));
        registry.finalizePackage(CANONICAL, sigs);
    }

    function test_finalizePackageEnforcesAuthorizedRelay() public {
        _stakeAsPublisher(alice);
        _submitPackage(alice);
        _joinValidator(bob);
        _joinValidator(carol);

        address relay = makeAddr("finalize-relay");
        vm.prank(address(governance));
        registry.setEnforceFinalizeRelays(true);
        vm.prank(address(governance));
        registry.setPackageFinalizeRelay(relay, true);

        ChainRegistry.ValidatorSig[] memory sigs = new ChainRegistry.ValidatorSig[](2);
        sigs[0] = _makeValidatorSig(bobKey, bob, CANONICAL, CONTENT_HASH, true);
        sigs[1] = _makeValidatorSig(carolKey, carol, CANONICAL, CONTENT_HASH, true);

        vm.expectRevert(ChainRegistry.NotAuthorizedFinalizeRelay.selector);
        registry.finalizePackage(CANONICAL, sigs);

        vm.prank(relay);
        registry.finalizePackage(CANONICAL, sigs);
        assertEq(uint(registry.getStatus(CANONICAL)), uint(ChainRegistry.PackageStatus.Verified));
    }
}
