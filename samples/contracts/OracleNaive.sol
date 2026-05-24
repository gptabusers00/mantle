// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// OracleNaive
// A protocol that consumes prices and timestamps without sanity checks. Several
// of these patterns are *worse* on a fast L2 like Mantle because the cheaper
// gas environment makes oracle/MEV interactions cheaper to attempt.

interface IOracle {
    function latestAnswer() external view returns (int256);
    function latestRoundData()
        external
        view
        returns (
            uint80 roundId,
            int256 answer,
            uint256 startedAt,
            uint256 updatedAt,
            uint80 answeredInRound
        );
}

interface IPool {
    function getReserves() external view returns (uint112, uint112, uint32);
}

contract OracleNaive {
    IOracle public oracle;
    IPool public pool;
    address public owner;

    constructor(address _oracle, address _pool) {
        oracle = IOracle(_oracle);
        pool = IPool(_pool);
        owner = msg.sender;
    }

    // !! AUDIT: latestAnswer is the deprecated Chainlink call — no staleness data
    function priceOldStyle() external view returns (int256) {
        return oracle.latestAnswer();
    }

    // !! AUDIT: ignores `updatedAt`, `answeredInRound` — accepts stale data
    function priceNoStalenessCheck() external view returns (int256) {
        (, int256 answer, , , ) = oracle.latestRoundData();
        return answer;
    }

    // !! AUDIT: uses a single spot DEX reserve ratio as the price oracle
    function spotPrice() external view returns (uint256) {
        (uint112 r0, uint112 r1, ) = pool.getReserves();
        return (uint256(r1) * 1e18) / uint256(r0);
    }

    // !! AUDIT: weak randomness — block.timestamp/blockhash are miner/sequencer
    // influenced. On Mantle's fast L2 cadence this is still adversarial.
    function pickWinner(address[] calldata players) external view returns (address) {
        uint256 idx = uint256(blockhash(block.number - 1)) % players.length;
        return players[idx];
    }

    // !! AUDIT: no slippage / minOut parameter on a swap-like entrypoint
    function swap(uint256 amountIn) external returns (uint256 amountOut) {
        uint256 price = uint256(oracle.latestAnswer());
        amountOut = (amountIn * price) / 1e18;
    }
}
