// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../Governance.sol";
import "../Registry.sol";
import "../testnet/DevGovernance.sol";

/// @dev Records calls so a test can see whether, and how often, a proposal ran.
contract TimelockTarget {
    uint256 public value;
    uint256 public calls;
    bool public failing;

    function setValue(uint256 newValue) external {
        require(!failing, "target failing");
        value = newValue;
        calls++;
    }

    function setFailing(bool newFailing) external {
        failing = newFailing;
    }

    /// Same signature as ChainRegistry.emergencyRevokePackage.
    function emergencyRevokePackage(string calldata, string calldata, uint8) external {
        calls++;
    }

    /// Same arguments as the call above, but not the emergency path.
    function revokePackage(string calldata, string calldata, uint8) external {
        calls++;
    }

    /// Shares its name with Governance.emergencyUnpause.
    function emergencyUnpause() external {
        calls++;
    }
}

/// @notice HIGH-6 / HI-18: an approved proposal must wait before it can run.
contract GovernanceTimelockTest is Test {
    Governance governance;
    TimelockTarget target;

    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    address carol = makeAddr("carol");
    address outsider = makeAddr("outsider");

    function setUp() public {
        // A realistic clock, so "0 + delay" can never pass by accident.
        vm.warp(1_800_000_000);
        address[] memory signers = new address[](3);
        signers[0] = alice;
        signers[1] = bob;
        signers[2] = carol;
        governance = new Governance(signers, 2);
        target = new TimelockTarget();
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    function _submit(address to, bytes memory data) internal returns (uint256 id) {
        vm.prank(alice);
        id = governance.submit(to, data, "test proposal");
    }

    function _vote(address signer, uint256 id) internal {
        vm.prank(signer);
        governance.vote(id, true);
    }

    function _approve(address to, bytes memory data) internal returns (uint256 id) {
        id = _submit(to, data);
        _vote(alice, id);
        _vote(bob, id);
    }

    function _approveSetValue(uint256 newValue) internal returns (uint256) {
        return _approve(address(target), abi.encodeCall(target.setValue, (newValue)));
    }

    function _execute(address signer, uint256 id) internal {
        vm.prank(signer);
        governance.execute(id);
    }

    function _status(uint256 id) internal view returns (Governance.ProposalStatus status) {
        (,,, status,,) = governance.getProposal(id);
    }

    function _assertStatus(uint256 id, Governance.ProposalStatus expected) internal view {
        assertEq(uint256(_status(id)), uint256(expected));
    }

    function _pause() internal {
        vm.prank(alice);
        governance.openPauseRequest("incident");
        vm.prank(bob);
        governance.confirmPauseRequest();
        assertTrue(governance.isPaused());
    }

    // ── The delay ─────────────────────────────────────────────────────────

    function test_delayIsFortyEightHours() public view {
        assertEq(governance.MIN_TIMELOCK_DELAY(), 48 hours);
        assertEq(governance.timelockDelay(), 48 hours);
        assertEq(governance.EXECUTION_GRACE_PERIOD(), 14 days);
    }

    /// Nodes and the explorer already read these numbers from deployed
    /// contracts, so the new state goes at the end.
    function test_existingStatusCodesAreUnchanged() public pure {
        assertEq(uint256(Governance.ProposalStatus.Pending), 0);
        assertEq(uint256(Governance.ProposalStatus.Executed), 1);
        assertEq(uint256(Governance.ProposalStatus.Cancelled), 2);
        assertEq(uint256(Governance.ProposalStatus.Queued), 3);
    }

    function test_thresholdQueuesInsteadOfExecuting() public {
        uint256 id = _submit(address(target), abi.encodeCall(target.setValue, (7)));
        _vote(alice, id);
        _assertStatus(id, Governance.ProposalStatus.Pending);

        vm.expectEmit(true, false, false, true, address(governance));
        emit Governance.ProposalQueued(id, block.timestamp + 48 hours);
        _vote(bob, id);

        _assertStatus(id, Governance.ProposalStatus.Queued);
        assertEq(target.calls(), 0, "the call must not run at the threshold");
        (uint256 executeAfter, uint256 expiresAt, uint256 cancelVotes) = governance.getQueue(id);
        assertEq(executeAfter, block.timestamp + 48 hours);
        assertEq(expiresAt, executeAfter + 14 days);
        assertEq(cancelVotes, 0);
    }

    function test_executeBeforeTheDelayReverts() public {
        uint256 id = _approveSetValue(7);
        uint256 executeAfter = block.timestamp + 48 hours;

        vm.expectRevert(abi.encodeWithSelector(Governance.TimelockNotElapsed.selector, executeAfter));
        _execute(alice, id);

        vm.warp(executeAfter - 1);
        vm.expectRevert(abi.encodeWithSelector(Governance.TimelockNotElapsed.selector, executeAfter));
        _execute(alice, id);

        assertEq(target.calls(), 0);
        _assertStatus(id, Governance.ProposalStatus.Queued);
    }

    function test_executeAfterTheDelaySucceedsOnce() public {
        uint256 id = _approveSetValue(7);
        vm.warp(block.timestamp + 48 hours);

        vm.expectEmit(true, false, false, false, address(governance));
        emit Governance.ProposalExecuted(id);
        _execute(carol, id);

        assertEq(target.value(), 7);
        _assertStatus(id, Governance.ProposalStatus.Executed);

        vm.expectRevert(Governance.ProposalNotQueued.selector);
        _execute(carol, id);
        assertEq(target.calls(), 1, "a proposal runs once");
    }

    function testFuzz_neverExecutesOutsideItsWindow(uint32 elapsed) public {
        uint256 id = _approveSetValue(7);
        vm.warp(block.timestamp + elapsed);

        bool inWindow = elapsed >= 48 hours && elapsed <= 48 hours + 14 days;
        if (!inWindow) vm.expectRevert();
        _execute(alice, id);

        assertEq(target.calls(), inWindow ? 1 : 0);
    }

    function test_executeNeedsApproval() public {
        uint256 id = _submit(address(target), abi.encodeCall(target.setValue, (7)));
        _vote(alice, id);
        vm.warp(block.timestamp + 48 hours);

        vm.expectRevert(Governance.ProposalNotQueued.selector);
        _execute(alice, id);

        vm.expectRevert(Governance.ProposalNotQueued.selector);
        _execute(alice, id + 1); // never submitted
    }

    /// Whoever executes picks the moment and the gas, so it stays with the signers.
    function test_onlySignersExecute() public {
        uint256 id = _approveSetValue(7);
        vm.warp(block.timestamp + 48 hours);

        vm.expectRevert(Governance.NotSigner.selector);
        _execute(outsider, id);
    }

    function test_votesStopOnceQueued() public {
        uint256 id = _approveSetValue(7);
        vm.expectRevert(Governance.ProposalNotPending.selector);
        _vote(carol, id);
    }

    /// The call can fail because of something temporary, so the approval stays.
    function test_failedExecutionStaysQueuedAndCanBeRetried() public {
        uint256 id = _approveSetValue(7);
        vm.warp(block.timestamp + 48 hours);
        target.setFailing(true);

        vm.expectRevert(Governance.ExecutionFailed.selector);
        _execute(alice, id);
        _assertStatus(id, Governance.ProposalStatus.Queued);

        target.setFailing(false);
        _execute(alice, id);
        assertEq(target.value(), 7);
    }

    /// Governance's own rules change through the same delay.
    function test_signerAndThresholdChangesWait() public {
        uint256 id = _approve(address(governance), abi.encodeCall(governance.addSigner, (outsider)));
        assertFalse(governance.isSigner(outsider));

        vm.warp(block.timestamp + 48 hours);
        _execute(alice, id);
        assertTrue(governance.isSigner(outsider));
    }

    // ── Expiry ────────────────────────────────────────────────────────────

    function test_unexecutedApprovalExpires() public {
        uint256 id = _approveSetValue(7);
        (, uint256 expiresAt,) = governance.getQueue(id);

        vm.prank(alice);
        vm.expectRevert(Governance.ProposalNotExpired.selector);
        governance.cancel(id);

        vm.warp(expiresAt + 1);
        vm.expectRevert(Governance.ProposalExpired.selector);
        _execute(alice, id);

        // Any signer can clear it, as for a proposal whose vote ran out.
        vm.prank(carol);
        governance.cancel(id);
        _assertStatus(id, Governance.ProposalStatus.Cancelled);
        assertEq(target.calls(), 0);
    }

    function test_executesUntilTheLastSecondOfTheWindow() public {
        uint256 id = _approveSetValue(7);
        (, uint256 expiresAt,) = governance.getQueue(id);
        vm.warp(expiresAt);
        _execute(alice, id);
        assertEq(target.value(), 7);
    }

    // ── Stopping an approved proposal ─────────────────────────────────────

    function test_asManySignersAsApproveCanCancel() public {
        uint256 id = _approveSetValue(7);

        vm.expectEmit(true, true, false, true, address(governance));
        emit Governance.ProposalCancelVoted(id, alice, 1);
        vm.prank(alice); // changed her mind
        governance.voteCancel(id);
        _assertStatus(id, Governance.ProposalStatus.Queued);

        vm.expectEmit(true, false, false, false, address(governance));
        emit Governance.ProposalCancelled(id);
        vm.prank(carol);
        governance.voteCancel(id);
        _assertStatus(id, Governance.ProposalStatus.Cancelled);

        vm.warp(block.timestamp + 48 hours);
        vm.expectRevert(Governance.ProposalNotQueued.selector);
        _execute(bob, id);
        assertEq(target.calls(), 0);
    }

    /// One stolen or hostile key must not be able to block governance.
    function test_oneSignerCannotCancel() public {
        uint256 id = _approveSetValue(7);
        vm.startPrank(carol);
        governance.voteCancel(id);
        vm.expectRevert(Governance.AlreadyVoted.selector);
        governance.voteCancel(id);
        vm.stopPrank();

        (,, uint256 cancelVotes) = governance.getQueue(id);
        assertEq(cancelVotes, 1);
        vm.warp(block.timestamp + 48 hours);
        _execute(alice, id);
        assertEq(target.value(), 7);
    }

    function test_cancelVotesNeedASignerAndAQueuedProposal() public {
        uint256 id = _submit(address(target), abi.encodeCall(target.setValue, (7)));
        vm.prank(alice);
        vm.expectRevert(Governance.ProposalNotQueued.selector);
        governance.voteCancel(id);

        _vote(alice, id);
        _vote(bob, id);
        vm.prank(outsider);
        vm.expectRevert(Governance.NotSigner.selector);
        governance.voteCancel(id);
    }

    // ── Changing the delay ────────────────────────────────────────────────

    function test_delayChangesOnlyByProposalAndWithinBounds() public {
        vm.prank(alice);
        vm.expectRevert("Only via governance proposal");
        governance.updateTimelockDelay(3 days);

        vm.startPrank(address(governance));
        vm.expectRevert("Invalid timelock delay");
        governance.updateTimelockDelay(48 hours - 1);
        vm.expectRevert("Invalid timelock delay");
        governance.updateTimelockDelay(3 days + 1);
        vm.stopPrank();

        uint256 id = _approve(address(governance), abi.encodeCall(governance.updateTimelockDelay, (3 days)));
        assertEq(governance.timelockDelay(), 48 hours);
        vm.warp(block.timestamp + 48 hours);
        _execute(alice, id);
        assertEq(governance.timelockDelay(), 3 days);
    }

    /// A proposal keeps the deadline it was queued with.
    function test_changingTheDelayDoesNotMoveQueuedProposals() public {
        uint256 id = _approveSetValue(7);
        (uint256 before,,) = governance.getQueue(id);
        vm.prank(address(governance));
        governance.updateTimelockDelay(3 days);
        (uint256 afterChange,,) = governance.getQueue(id);
        assertEq(afterChange, before);
    }

    /// The longest vote plus the longest delay must end before a validator
    /// application expires, or governance could never approve one.
    function test_longestDelayStillFitsAValidatorApplication() public view {
        uint256 applicationTimeout = 7 days; // Staking.APPLICATION_TIMEOUT
        assertLt(governance.votingPeriod() + governance.MAX_TIMELOCK_DELAY(), applicationTimeout);
    }

    // ── Emergency paths stay immediate ────────────────────────────────────

    function test_pauseAndUnpauseDoNotWait() public {
        _pause();
        vm.prank(alice);
        uint256 id = governance.submitEmergencyUnpause("resolved");
        _vote(alice, id);
        _vote(bob, id);
        assertFalse(governance.isPaused());
        _assertStatus(id, Governance.ProposalStatus.Executed);
    }

    function test_emergencyRevocationDoesNotWait() public {
        assertEq(
            ChainRegistry.emergencyRevokePackage.selector,
            target.emergencyRevokePackage.selector,
            "test target must match the real registry"
        );
        uint256 id = _approve(
            address(target),
            abi.encodeCall(target.emergencyRevokePackage, ("npm:bad@1.0.0", "malware", 2))
        );
        assertEq(target.calls(), 1);
        _assertStatus(id, Governance.ProposalStatus.Executed);
    }

    function test_ordinaryRevocationWaits() public {
        _approve(address(target), abi.encodeCall(target.revokePackage, ("npm:bad@1.0.0", "policy", 2)));
        assertEq(target.calls(), 0);
    }

    /// Only this contract's own unpause is exempt, not any function that
    /// happens to share its name.
    function test_unpauseOnAnotherContractWaits() public {
        _approve(address(target), abi.encodeCall(target.emergencyUnpause, ()));
        assertEq(target.calls(), 0);
    }

    function test_callsWithoutASelectorWait() public {
        uint256 empty = _approve(address(target), "");
        uint256 short = _approve(address(target), hex"aabb");
        _assertStatus(empty, Governance.ProposalStatus.Queued);
        _assertStatus(short, Governance.ProposalStatus.Queued);
    }

    // ── Local development ─────────────────────────────────────────────────

    function test_devGovernanceHasNoDelayButOnlyOnAnvil() public {
        address[] memory signers = new address[](1);
        signers[0] = alice;

        assertEq(block.chainid, 31337);
        DevGovernance dev = new DevGovernance(signers, 1);
        vm.startPrank(alice);
        uint256 id = dev.submit(address(target), abi.encodeCall(target.setValue, (9)), "dev");
        dev.vote(id, true);
        dev.execute(id);
        vm.stopPrank();
        assertEq(target.value(), 9);

        vm.chainId(11155111);
        vm.expectRevert("DevGovernance only allowed on Anvil chain 31337");
        new DevGovernance(signers, 1);
    }
}
