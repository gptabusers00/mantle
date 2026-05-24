// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// VulnerableBank
// A demo contract showing several classical security issues. Used by
// MantleAudit's test suite — the static analyzer is expected to flag every
// finding marked with "// !! AUDIT:" below.

contract VulnerableBank {
    address public owner;
    mapping(address => uint256) public balances;
    uint256 public totalDeposits;

    constructor() {
        owner = msg.sender;
    }

    // !! AUDIT: tx.origin used for authorization (phishing risk)
    modifier onlyOwner() {
        require(tx.origin == owner, "not owner");
        _;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    // !! AUDIT: classic reentrancy — external call before state update
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        balances[msg.sender] -= amount;
        totalDeposits -= amount;
    }

    // !! AUDIT: unchecked low-level call return value
    function payout(address payable to, uint256 amount) external onlyOwner {
        to.call{value: amount}("");
    }

    // !! AUDIT: missing access control on a state-changing function
    function setOwner(address newOwner) external {
        owner = newOwner;
    }

    // !! AUDIT: weak randomness using block variables
    function lottery() external view returns (uint256) {
        return uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao, msg.sender)));
    }

    // !! AUDIT: DoS-by-revert in a loop (single failing recipient blocks all)
    address[] public investors;
    function distribute() external onlyOwner {
        uint256 share = address(this).balance / investors.length;
        for (uint256 i = 0; i < investors.length; i++) {
            (bool ok, ) = investors[i].call{value: share}("");
            require(ok, "send failed");
        }
    }
}
