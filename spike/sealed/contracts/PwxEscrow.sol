// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.36;

/// PWX sealed works: escrow for one sale (docs/SEALED.md, way A). SPIKE: unaudited, test money only.
///
/// The buyer deposits the full price. Revealing the secret pays the seller and the artist and makes
/// the secret public in the same transaction. After the deadline the buyer gets everything back.
/// No owner, no fee, no pause, no upgrade. Use only plain ERC-20 tokens (no transfer fee, no rebasing).

interface IERC20 {
    function balanceOf(address who) external view returns (uint256);
}

contract PwxEscrow {
    struct Sale {
        address token;
        address buyer;
        address seller;
        address artist;
        uint256 sellerAmount;
        uint256 artistAmount;
        bytes32 secretHash; // SHA-256 of the 32-byte secret
        uint64 deadline; // unix seconds: claims before it, refunds from it on
        bytes32 offer; // hash of the seller's signed offer
    }

    enum State { None, Open, Paid, Refunded }

    mapping(bytes32 id => State) public state;
    /// Money a token refused to deliver. Only the address it belongs to can receive it.
    mapping(address token => mapping(address who => uint256)) public owed;

    event Deposited(bytes32 indexed id, bytes32 indexed offer, Sale sale);
    event Released(bytes32 indexed id, bytes32 indexed offer, bytes32 secret);
    event Refunded(bytes32 indexed id, bytes32 indexed offer);
    event Held(address indexed token, address indexed who, uint256 amount);

    error BadSale();
    error BadState();
    error TooLate();
    error TooEarly();
    error WrongSecret();
    error TokenFailed();
    error Reentered();

    uint256 private lock = 1;

    modifier once() {
        if (lock != 1) revert Reentered();
        lock = 2;
        _;
        lock = 1;
    }

    /// Every term is in the id, so changing any of them names a different, unfunded sale.
    function saleId(Sale calldata s) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), s));
    }

    function deposit(Sale calldata s) external once returns (bytes32 id) {
        if (
            msg.sender != s.buyer || s.seller == address(0) || s.artist == address(0)
                || s.seller == address(this) || s.artist == address(this) || s.token.code.length == 0
                || s.sellerAmount + s.artistAmount == 0 || s.deadline <= block.timestamp
        ) revert BadSale();
        id = saleId(s);
        if (state[id] != State.None) revert BadState();
        state[id] = State.Open;

        uint256 total = s.sellerAmount + s.artistAmount;
        uint256 before = IERC20(s.token).balanceOf(address(this));
        if (!_call(s.token, abi.encodeWithSelector(0x23b872dd, s.buyer, address(this), total))) revert TokenFailed();
        if (IERC20(s.token).balanceOf(address(this)) != before + total) revert TokenFailed();
        emit Deposited(id, s.offer, s);
    }

    /// Anyone may send the secret: the money only goes to the two addresses fixed at deposit.
    function release(Sale calldata s, bytes32 secret) external once {
        bytes32 id = saleId(s);
        if (state[id] != State.Open) revert BadState();
        if (block.timestamp >= s.deadline) revert TooLate();
        if (sha256(abi.encodePacked(secret)) != s.secretHash) revert WrongSecret();
        state[id] = State.Paid;
        // A refused payment must not undo the release: a failed transaction would still show the
        // secret to everyone, and the buyer could then take a refund as well.
        _pay(s.token, s.seller, s.sellerAmount);
        _pay(s.token, s.artist, s.artistAmount);
        emit Released(id, s.offer, secret);
    }

    /// Anyone may trigger it: the money only goes to the buyer.
    function refund(Sale calldata s) external once {
        bytes32 id = saleId(s);
        if (state[id] != State.Open) revert BadState();
        if (block.timestamp < s.deadline) revert TooEarly();
        state[id] = State.Refunded;
        _pay(s.token, s.buyer, s.sellerAmount + s.artistAmount);
        emit Refunded(id, s.offer);
    }

    /// Retries a payment the token refused earlier. It can only go to `who`.
    function collect(address token, address who) external once {
        uint256 amount = owed[token][who];
        if (amount == 0) revert BadState();
        owed[token][who] = 0;
        if (!_call(token, abi.encodeWithSelector(0xa9059cbb, who, amount))) revert TokenFailed();
    }

    function _pay(address token, address to, uint256 amount) private {
        if (amount == 0) return;
        if (!_call(token, abi.encodeWithSelector(0xa9059cbb, to, amount))) {
            owed[token][to] += amount;
            emit Held(token, to, amount);
        }
    }

    /// Accepts tokens that return nothing as well as those that return true.
    function _call(address token, bytes memory data) private returns (bool) {
        (bool ok, bytes memory out) = token.call(data);
        return ok && (out.length == 0 || (out.length == 32 && uint256(bytes32(out)) == 1));
    }
}
