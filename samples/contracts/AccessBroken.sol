// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// AccessBroken
// Demonstrates assorted access-control mistakes. Each function marked
// "// !! AUDIT" should be flagged by MantleAudit.

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

contract AccessBroken {
    address public owner;
    IERC20 public token;
    uint256 public rate;

    constructor(address _token) {
        owner = msg.sender;
        token = IERC20(_token);
    }

    // !! AUDIT: default visibility (was-private intent, actually public on older
    // pragmas; on >=0.5 this won't compile, but the pattern of missing explicit
    // visibility on functions is still a code smell we want to surface).
    function _internalHelper() external {
        rate += 1;
    }

    // !! AUDIT: setter with no access control — anyone can change the rate
    function setRate(uint256 newRate) external {
        rate = newRate;
    }

    // !! AUDIT: ownership transfer in one step, no two-step accept pattern
    function transferOwnership(address newOwner) external {
        require(msg.sender == owner, "not owner");
        owner = newOwner;
    }

    // !! AUDIT: drains tokens with only tx.origin check (phishable)
    function rescue(uint256 amount) external {
        require(tx.origin == owner, "not owner");
        token.transfer(msg.sender, amount);
    }

    // !! AUDIT: selfdestruct gated by a stale, removable check
    function kill() external {
        if (msg.sender == owner) {
            selfdestruct(payable(owner));
        }
    }

    // !! AUDIT: delegatecall to user-supplied target — full takeover risk
    function execute(address target, bytes calldata data) external returns (bytes memory) {
        require(msg.sender == owner, "not owner");
        (bool ok, bytes memory ret) = target.delegatecall(data);
        require(ok, "delegatecall failed");
        return ret;
    }
}
