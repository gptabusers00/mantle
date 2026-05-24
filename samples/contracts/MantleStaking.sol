// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// MantleStaking
// A staking contract drafted with Ethereum-mainnet assumptions, then deployed
// to Mantle. The static analyzer is expected to surface Mantle-specific
// concerns: hard-coded mainnet token addresses, mainnet gas heuristics, and
// missing handling of Mantle ecosystem tokens (mETH, MNT, fBTC, USDY).

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address) external view returns (uint256);
}

contract MantleStaking {
    // !! AUDIT MANTLE: hard-coded Ethereum-mainnet WETH — wrong network
    address public constant WETH = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;

    // !! AUDIT MANTLE: hard-coded Ethereum-mainnet stETH — not deployed on Mantle
    address public constant STETH = 0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84;

    // !! AUDIT: hard-coded gas limit copied from L1 patterns; Mantle's fee
    // dynamics differ — opcode pricing + EigenDA calldata cost — so blanket
    // limits like this are fragile.
    uint256 public constant FORWARD_GAS = 30000;

    IERC20 public stakingToken;
    address public owner;
    uint256 public totalStaked;
    mapping(address => uint256) public stakedBalance;

    constructor(address _stakingToken) {
        stakingToken = IERC20(_stakingToken);
        owner = msg.sender;
    }

    function stake(uint256 amount) external {
        stakingToken.transferFrom(msg.sender, address(this), amount);
        stakedBalance[msg.sender] += amount;
        totalStaked += amount;
    }

    // !! AUDIT: unstake transfers before deducting balance (reentrancy)
    function unstake(uint256 amount) external {
        require(stakedBalance[msg.sender] >= amount, "insufficient stake");
        stakingToken.transfer(msg.sender, amount);
        stakedBalance[msg.sender] -= amount;
    }

    // !! AUDIT MANTLE: timing assumes ~12s Ethereum block times. On Mantle, the
    // sequencer can produce blocks much faster; use timestamps not block counts.
    function rewardsAfterBlocks(uint256 startBlock) external view returns (uint256) {
        uint256 blocks = block.number - startBlock;
        // 1 token per ~12 seconds, assuming Ethereum mainnet cadence
        return blocks * 1 ether / 1; // intentionally rough
    }

    // !! AUDIT: forwarded gas may be too low for some recipients on Mantle's
    // opcode pricing; prefer explicit external interface calls.
    function withdrawRewards(address payable to, uint256 amount) external {
        require(msg.sender == owner, "not owner");
        (bool ok, ) = to.call{value: amount, gas: FORWARD_GAS}("");
        require(ok, "transfer failed");
    }

    // !! AUDIT MANTLE: missing support for canonical Mantle ecosystem tokens
    // (mETH, MNT, fBTC, USDY) — staking router should at minimum acknowledge
    // these as known assets.
}
