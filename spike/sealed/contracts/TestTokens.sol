// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.36;

/// Test tokens only. Never deploy to a real network.
contract TestCoin {
    uint8 public constant decimals = 6;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bool) public blocked;

    function mint(address to, uint256 n) external { balanceOf[to] += n; }
    function setBlocked(address who, bool b) external { blocked[who] = b; }
    function approve(address who, uint256 n) external returns (bool) { allowance[msg.sender][who] = n; return true; }
    function transfer(address to, uint256 n) external virtual returns (bool) { _move(msg.sender, to, n); return true; }
    function transferFrom(address from, address to, uint256 n) external virtual returns (bool) {
        allowance[from][msg.sender] -= n;
        _move(from, to, n);
        return true;
    }
    function _move(address from, address to, uint256 n) internal virtual {
        require(!blocked[from] && !blocked[to], "blocked");
        balanceOf[from] -= n;
        balanceOf[to] += n;
    }
}

/// Takes 1% of every transfer, so the escrow would receive too little.
contract FeeCoin is TestCoin {
    function _move(address from, address to, uint256 n) internal override {
        balanceOf[from] -= n;
        balanceOf[to] += n - n / 100;
    }
}

/// Calls back into the escrow while paying out.
contract SneakyCoin is TestCoin {
    address target;
    bytes data;
    bool public innerWorked;
    function arm(address t, bytes calldata d) external { target = t; data = d; }
    function _move(address from, address to, uint256 n) internal override {
        super._move(from, to, n);
        if (target != address(0) && from == target) {
            (bool ok,) = target.call(data);
            if (ok) innerWorked = true;
        }
    }
}
