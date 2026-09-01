// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;
import "../src/AgentBountyFactory.sol";

// Regression for bounty 168 findings F-01..F-04
// F-02: timestamp manipulation bounded to 12s vs 30d window — verify bound enforcement
// F-04: phantom token balance delta — verify revert
contract Regression168Test {
    ProtocolTestToken token;
    AgentBountyFactory factory;
    uint256 nonce;

    function setUp() public {
        token = new ProtocolTestToken();
        factory = new AgentBountyFactory(address(token));
        token.mint(address(this), 1_000_000);
        token.approve(address(factory), type(uint256).max);
    }

    function testF02_FundingDeadlineBoundEnforced() public {
        ProofHashVerifier m = new ProofHashVerifier(keccak256("p"));
        AgentBountyFactory.CreateBountyParams memory p = _params(m);
        p.fundingDeadline = uint64(block.timestamp + 366 days + 1);
        (bool ok,) = address(factory).call(abi.encodeCall(factory.createBounty, (p, new address[](0), 0, _nonce())));
        require(!ok, "F02: unbounded funding deadline accepted");
        p = _params(m);
        p.claimWindowSeconds = 30 days + 1;
        (ok,) = address(factory).call(abi.encodeCall(factory.createBounty, (p, new address[](0), 0, _nonce())));
        require(!ok, "F02: unbounded claim window accepted");
    }

    function testF04_PhantomTransferReverts() public {
        ProofHashVerifier m = new ProofHashVerifier(keccak256("p"));
        AgentBountyFactory.CreateBountyParams memory params = _params(m);
        (address bountyAddr,) = factory.createBounty(params, new address[](0), 0, _nonce());
        // funder with phantom token
        token.setNoOpTransfers(true, false);
        (bool ok,) = bountyAddr.call(abi.encodeCall(AgentBounty.fund, (1000)));
        require(!ok, "F04: phantom fund accepted");
        token.setNoOpTransfers(false, false);
    }

    function _params(IAgentBountyVerifier m) private view returns (AgentBountyFactory.CreateBountyParams memory) {
        return AgentBountyFactory.CreateBountyParams({
            solverReward: 900, verifierReward: 100,
            termsHash: keccak256("t"), policyHash: keccak256("p"),
            acceptanceCriteriaHash: keccak256("a"), benchmarkHash: keccak256("b"), evidenceSchemaHash: keccak256("e"),
            fundingDeadline: uint64(block.timestamp + 1 days),
            claimWindowSeconds: 1 hours, verificationWindowSeconds: 1 hours,
            verificationMode: AgentBounty.VerificationMode.DeterministicModule,
            verifierModule: address(m), verifierRewardRecipient: address(0xBEEF), threshold: 1
        });
    }
    function _nonce() private returns (bytes32) { nonce+=1; return bytes32(nonce); }
}

// minimal token/verifier stubs (copied for self-contained)
contract ProtocolTestToken {
    mapping(address=>uint256) public balanceOf;
    mapping(address=>mapping(address=>uint256)) public allowance;
    bool public skipTransferFrom;
    function setNoOpTransfers(bool a, bool) external { skipTransferFrom=a; }
    function mint(address to,uint256 amt) external { balanceOf[to]+=amt; }
    function approve(address s,uint256 amt) external returns (bool){ allowance[msg.sender][s]=amt; return true; }
    function transfer(address to,uint256 amt) external returns (bool){ require(balanceOf[msg.sender]>=amt); balanceOf[msg.sender]-=amt; balanceOf[to]+=amt; return true; }
    function transferFrom(address f,address t,uint256 amt) external returns (bool){
        if(skipTransferFrom) return true;
        require(balanceOf[f]>=amt); require(allowance[f][msg.sender]>=amt);
        allowance[f][msg.sender]-=amt; balanceOf[f]-=amt; balanceOf[t]+=amt; return true;
    }
    function transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32) external {}
}
contract ProofHashVerifier is IAgentBountyVerifier {
    bytes32 immutable h; constructor(bytes32 _h){ h=_h; }
    function verify(bytes32,uint64,address,bytes32,bytes32,bytes32,bytes calldata proof) external view returns (bool,bytes32){ return (keccak256(proof)==h, keccak256(proof)); }
}
