// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../Staking.sol";
import "../Governance.sol";
import "../Reputation.sol";
import "../CregToken.sol";

/// @notice ADR-016 phase 1 drill (local contracts only; no live chain):
/// a Governance proposal built the way `creg evidence slash-proposal`
/// builds it — `slashSeverity(account, Critical, slash_reason)` for an
/// Active accused, `slash(account, amount, slash_reason)` for an
/// unbonding one — executes at the 2-of-3 threshold and moves stake to
/// the slash pool. Also pins the current contract limits the runbook
/// depends on: one Critical slash does not eject, three do, and
/// `slashSeverity` cannot percent-slash unbonding stake.
contract EquivocationSlashPhase1Test is Test {
    Staking staking;
    Governance governance;
    CregToken cregToken;
    Reputation reputation;

    address signer1 = makeAddr("gov-signer-1");
    address signer2 = makeAddr("gov-signer-2");
    address signer3 = makeAddr("gov-signer-3");
    address registry = makeAddr("registry");
    address val = makeAddr("accused-validator");

    uint256 constant VAL_STAKE = 100e18;

    string constant REASON_1 =
        "equivocation:v1:commit:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    string constant REASON_2 =
        "equivocation:v1:commit:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    string constant REASON_3 =
        "equivocation:v1:prepare:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    function setUp() public {
        address[] memory signers = new address[](3);
        signers[0] = signer1;
        signers[1] = signer2;
        signers[2] = signer3;
        governance = new Governance(signers, 2);
        cregToken = new CregToken(address(this), address(this), address(this), address(this));
        staking = new Staking(address(governance), address(cregToken));
        reputation = new Reputation(address(governance));
        staking.setContracts(registry, address(reputation));

        cregToken.transfer(val, VAL_STAKE);
        vm.startPrank(val);
        cregToken.approve(address(staking), VAL_STAKE);
        staking.applyToBeValidator(VAL_STAKE);
        vm.stopPrank();

        vm.prank(address(governance));
        staking.approveValidator(val);
        assertTrue(staking.isActiveValidator(val), "setup: validator must be active");
    }

    function _valStake(address who) internal view returns (uint256 s) {
        (s,,,,,) = staking.validators(who);
    }

    function _valSlashCount(address who) internal view returns (uint256 c) {
        (,,, c,,) = staking.validators(who);
    }

    function _valState(address who) internal view returns (Staking.ValidatorState s) {
        (, s,,,,) = staking.validators(who);
    }

    /// Submit + approve a Governance proposal (2-of-3 queues it).
    function _queueProposal(bytes memory callData, string memory description)
        internal
        returns (uint256 id)
    {
        vm.prank(signer1);
        id = governance.submit(address(staking), callData, description);
        vm.prank(signer1);
        governance.vote(id, true);
        vm.prank(signer2);
        governance.vote(id, true);
    }

    /// Approve a Governance proposal, wait out the delay and execute it.
    function _executeProposal(bytes memory callData, string memory description) internal {
        uint256 id = _queueProposal(callData, description);
        vm.warp(block.timestamp + governance.timelockDelay());
        vm.prank(signer1);
        governance.execute(id);
    }

    function _severityCalldata(string memory reason) internal view returns (bytes memory) {
        // The exact signature string `creg evidence slash-proposal` encodes.
        return abi.encodeWithSignature(
            "slashSeverity(address,uint8,string)",
            val,
            uint8(Staking.Severity.Critical),
            reason
        );
    }

    /// One Critical slash: 30% to the pool, slashCount 1, still Active even
    /// though 70 CREG is below the 100 CREG minimum (no recheck on slash).
    function test_governanceProposal_criticalSlashExecutes() public {
        uint256 epochBefore = staking.validatorSetEpoch();

        uint256 id = _queueProposal(_severityCalldata(REASON_1), "ADR-016 equivocation slash");
        assertEq(_valStake(val), VAL_STAKE, "approval alone must not slash");

        // After the delay any signer executes; the slash event fires in that call.
        vm.warp(block.timestamp + governance.timelockDelay());
        vm.expectEmit(true, false, false, true, address(staking));
        emit Staking.Slashed(val, 30e18, REASON_1);
        vm.prank(signer3);
        governance.execute(id);

        assertEq(_valStake(val), 70e18, "Critical must take 30% of validator stake");
        assertEq(_valSlashCount(val), 1, "slashCount must increment");
        assertEq(staking.slashPool(), 30e18, "slashed stake must reach the pool");
        assertTrue(staking.isActiveValidator(val), "one slash must not eject");
        assertEq(staking.validatorSetEpoch(), epochBefore, "no membership change yet");
    }

    /// Three proven offenses eject to unbonding and advance the epoch once,
    /// which is what `validator_set_sync` turns into a certified transition.
    function test_threeCriticalSlashes_ejectToUnbonding() public {
        uint256 epochBefore = staking.validatorSetEpoch();

        _executeProposal(_severityCalldata(REASON_1), "offense 1");
        _executeProposal(_severityCalldata(REASON_2), "offense 2");
        assertTrue(staking.isActiveValidator(val), "active before third slash");

        _executeProposal(_severityCalldata(REASON_3), "offense 3");

        assertEq(_valStake(val), 343e17, "100 -> 70 -> 49 -> 34.3 CREG");
        assertEq(_valSlashCount(val), 3, "three offenses recorded");
        assertEq(
            uint8(_valState(val)),
            uint8(Staking.ValidatorState.Unbonding),
            "third slash must eject to unbonding"
        );
        assertFalse(staking.isActiveValidator(val), "ejected validator left the active set");
        assertEq(staking.validatorSetEpoch(), epochBefore + 1, "one membership exit");
        assertEq(staking.slashPool(), 657e17, "pool holds the three slashes");
    }

    /// Current contract limit the runbook works around: `slashSeverity`
    /// percentages use publisher stake for a non-Active account, so it
    /// reverts for a pure unbonding validator. The exact-amount `slash`
    /// (what `slash-proposal --exact-amount-wei` emits) still works while
    /// unbonding, and nothing can be slashed after withdrawal.
    function test_unbondingAccused_needsExactAmountSlash() public {
        vm.prank(val);
        staking.initiateUnbonding();

        vm.prank(address(governance));
        vm.expectRevert(Staking.InvalidSlashAmount.selector);
        staking.slashSeverity(val, Staking.Severity.Critical, REASON_1);

        uint256 exact = (_valStake(val) * 30) / 100;
        bytes memory callData = abi.encodeWithSignature(
            "slash(address,uint256,string)", val, exact, REASON_1
        );
        _executeProposal(callData, "ADR-016 equivocation slash (unbonding)");

        assertEq(_valStake(val), VAL_STAKE - exact, "exact slash must hit unbonding stake");
        assertEq(_valSlashCount(val), 0, "unbonding slashes do not increment slashCount");
        assertEq(staking.slashPool(), exact, "pool holds the exact slash");

        // After the unbonding period the remainder withdraws; the window closes.
        vm.warp(block.timestamp + 14 days);
        uint256 balanceBefore = cregToken.balanceOf(val);
        vm.prank(val);
        staking.withdrawValidatorStake();
        assertEq(
            cregToken.balanceOf(val) - balanceBefore,
            VAL_STAKE - exact,
            "validator keeps only the un-slashed remainder"
        );

        vm.prank(address(governance));
        vm.expectRevert(Staking.InsufficientStake.selector);
        staking.slash(val, 1, REASON_2);
    }

    /// The delay gives the accused time to start unbonding. That makes a queued
    /// `slashSeverity` fail, while an exact-amount `slash` lands in both states
    /// and still counts as an offense on an Active validator. The runbook
    /// therefore always builds the exact-amount call.
    function test_accusedCanDodgeAQueuedSeveritySlash_butNotAnExactOne() public {
        uint256 amount = (VAL_STAKE * 30) / 100;
        bytes memory exactCall = abi.encodeWithSignature(
            "slash(address,uint256,string)", val, amount, REASON_1
        );
        uint256 severityId = _queueProposal(_severityCalldata(REASON_1), "by severity");
        uint256 exactId = _queueProposal(exactCall, "exact amount");

        vm.prank(val);
        staking.initiateUnbonding();
        vm.warp(block.timestamp + governance.timelockDelay());

        vm.prank(signer1);
        vm.expectRevert(Governance.ExecutionFailed.selector);
        governance.execute(severityId);
        assertEq(_valStake(val), VAL_STAKE, "the severity slash was dodged");

        vm.prank(signer1);
        governance.execute(exactId);
        assertEq(_valStake(val), VAL_STAKE - amount, "the exact slash still lands");
    }

    function test_exactAmountSlashCountsAsAnOffenseWhileActive() public {
        bytes memory exactCall = abi.encodeWithSignature(
            "slash(address,uint256,string)", val, (VAL_STAKE * 30) / 100, REASON_1
        );
        _executeProposal(exactCall, "exact amount");
        assertEq(_valStake(val), 70e18);
        assertEq(_valSlashCount(val), 1, "same offense count as slashSeverity");
        assertTrue(staking.isActiveValidator(val));
    }

    /// Known procedural hazard (ADR-016 phase 1): Governance has no
    /// evidence-id dedup, so the same reason proposed twice slashes twice.
    /// The runbook's pre-submission `Slashed`-event check exists because
    /// of this; it is pinned here so a future contract change is visible.
    function test_governanceHasNoEvidenceDedup_sameReasonSlashesTwice() public {
        _executeProposal(_severityCalldata(REASON_1), "first submission");
        _executeProposal(_severityCalldata(REASON_1), "duplicate submission");

        assertEq(_valSlashCount(val), 2, "duplicate proposals slash twice today");
        assertEq(_valStake(val), 49e18, "stake reduced by two Critical slashes");
    }
}
