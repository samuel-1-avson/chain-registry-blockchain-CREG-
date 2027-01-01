// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "../Governance.sol";

/// @notice Governance without the execution delay, for local Anvil networks only.
/// @dev Proposals are still queued and still need `execute`; they just do not wait,
///      so a local deployment can be set up in one script run.
contract DevGovernance is Governance {
    constructor(address[] memory _signers, uint256 _threshold) Governance(_signers, _threshold) {
        require(block.chainid == 31337, "DevGovernance only allowed on Anvil chain 31337");
        timelockDelay = 0;
    }
}
