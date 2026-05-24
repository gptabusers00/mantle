// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// GasGuzzler
// Functionally correct but wasteful. MantleAudit should surface gas savings
// across storage layout, loop patterns, error strings, visibility, and
// calldata vs memory.

contract GasGuzzler {
    // !! AUDIT: poor storage packing — bool + uint256 + bool wastes a slot
    bool public paused;
    uint256 public totalSupply;
    bool public initialized;

    // !! AUDIT: state variables that never change should be immutable/constant
    address public admin;
    uint256 public deploymentTime;

    mapping(address => uint256) public balances;
    address[] public holders;

    constructor() {
        admin = msg.sender;
        deploymentTime = block.timestamp;
    }

    // !! AUDIT: function only called externally — should be `external`, not `public`
    // !! AUDIT: array argument should be `calldata`, not `memory`, for external calls
    function airdrop(address[] memory recipients, uint256 amount) public {
        // !! AUDIT: storage read (totalSupply) inside a loop — cache into local
        for (uint256 i = 0; i < recipients.length; i++) {
            balances[recipients[i]] += amount;
            totalSupply += amount; // storage write inside loop
        }
    }

    // !! AUDIT: long require string — use custom errors (saves bytecode + runtime gas)
    function transfer(address to, uint256 amount) external {
        require(balances[msg.sender] >= amount, "GasGuzzler: insufficient balance for transfer operation");
        balances[msg.sender] -= amount;
        balances[to] += amount;
    }

    // !! AUDIT: loop counter could use `unchecked` increment on >=0.8.20
    function sumHolders() external view returns (uint256 total) {
        for (uint256 i = 0; i < holders.length; i++) {
            total += balances[holders[i]];
        }
    }

    // !! AUDIT: redundant zero-init (Solidity zero-inits by default)
    function initOnce() external {
        require(!initialized, "already");
        uint256 zero = 0;
        totalSupply = zero;
        initialized = true;
    }

    // !! AUDIT: == true comparison is wasteful
    function maybePause() external {
        if (paused == false) {
            paused = true;
        }
    }
}
