// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() { owner = msg.sender; }

    function deposit() external payable { balances[msg.sender] += msg.value; }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "fail");
        balances[msg.sender] = 0;
    }

    function setOwner(address newOwner) external { owner = newOwner; }

    function kill() external { selfdestruct(payable(msg.sender)); }

    function auth() external view returns (bool) { return tx.origin == owner; }

    function pay(address a) external { a.call{value: 1}(""); }

    function initialize(address o) external { owner = o; }
}
