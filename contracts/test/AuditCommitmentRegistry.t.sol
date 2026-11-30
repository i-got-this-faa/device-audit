// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

import {AuditCommitmentRegistry} from "../src/AuditCommitmentRegistry.sol";

interface Vm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function chainId(uint256 newChainId) external;
    function prank(address sender) external;
    function assume(bool condition) external pure;
    function expectRevert(bytes calldata revertData) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
    function readFile(string calldata path) external view returns (string memory);
    function parseJson(string calldata json) external pure returns (bytes memory);
    function parseBytes(string calldata value) external pure returns (bytes memory);
}

contract AuditCommitmentRegistryTest {
    // Foundry's built-in testing interface.
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address private constant ADMIN = address(0xA1);
    address private constant WRITER = address(0xB1);
    address private constant NEW_WRITER = address(0xB2);
    address private constant SUCCESSOR = address(0xA2);
    address private constant OUTSIDER = address(0xC1);
    bytes32 private constant ID = bytes32(uint256(42));
    bytes32 private constant DIGEST = bytes32(uint256(84));

    // Foundry decodes JSON object fields in alphabetical order.
    struct Vector {
        string blinded_sha256;
        uint256 chain_id;
        string chain_sha256;
        string commitment_id;
        string encoded_hex;
        string manifest_sha256;
        string name;
        address registry_address;
    }

    AuditCommitmentRegistry private registry;

    function setUp() public {
        registry = new AuditCommitmentRegistry(ADMIN);
    }

    function testCanonicalVectorsAndLocalAnchor() public {
        Vector[] memory vectors =
            abi.decode(vm.parseJson(vm.readFile("fixtures/commitment/v1-vectors.json")), (Vector[]));
        require(vectors.length == 3, "expected three CHAIN07 vectors");
        for (uint256 i = 0; i < vectors.length; ++i) {
            Vector memory vector = vectors[i];
            bytes memory preimage = abi.encodePacked(
                "device-audit/evm-commitment/v1\x00",
                vector.chain_id,
                vector.registry_address,
                bytes32(parseHex(vector.commitment_id)),
                bytes32(parseHex(vector.blinded_sha256))
            );
            require(keccak256(preimage) == keccak256(parseHex(vector.encoded_hex)), "preimage mismatch");
            require(sha256(preimage) == bytes32(parseHex(vector.chain_sha256)), "SHA-256 mismatch");
        }
        require(
            bytes32(parseHex(vectors[0].chain_sha256)) != bytes32(parseHex(vectors[1].chain_sha256)),
            "chain binding missing"
        );
        require(
            bytes32(parseHex(vectors[0].chain_sha256)) != bytes32(parseHex(vectors[2].chain_sha256)),
            "registry binding missing"
        );

        Vector memory fixture = vectors[0];
        // Rebind the fixture to this actual local deployment. The version
        // prefix and the last two fields stay identical to the canonical bytes.
        bytes memory localPreimage = parseHex(fixture.encoded_hex);
        bytes memory localDomain = abi.encodePacked(block.chainid, address(registry));
        uint256 prefixLength = bytes("device-audit/evm-commitment/v1\x00").length;
        for (uint256 i = 0; i < localDomain.length; ++i) {
            localPreimage[prefixLength + i] = localDomain[i];
        }
        bytes32 localDigest = sha256(localPreimage);
        require(localDigest != bytes32(parseHex(fixture.chain_sha256)), "expected local domain");
        bytes32 localId = bytes32(parseHex(fixture.commitment_id));

        authorize(WRITER, true);
        vm.recordLogs();
        vm.prank(WRITER);
        registry.anchor(1, localId, localDigest);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        require(logs.length == 1, "expected exactly one log");
        require(logs[0].emitter == address(registry), "wrong registry");
        require(logs[0].topics.length == 2, "wrong event topics");
        require(logs[0].topics[0] == keccak256("Anchored(uint8,bytes32,bytes32)"), "wrong event");
        require(logs[0].topics[1] == localId, "wrong indexed ID");
        require(keccak256(logs[0].data) == keccak256(abi.encode(uint8(1), localDigest)), "wrong event data");
        vm.prank(OUTSIDER);
        assertAnchor(localId, 1, localDigest);
    }

    function testOnlyExplicitlyAuthorizedWritersCanAnchor() public {
        require(!registry.authorizedWriters(WRITER), "writer was authorized implicitly");
        assertAnchor(ID, 0, bytes32(0));
        expectUnauthorizedAnchor(WRITER);
        expectUnauthorizedAnchor(ADMIN);
        expectUnauthorizedAnchor(address(this));
        assertAnchor(ID, 0, bytes32(0));

        authorize(WRITER, true);
        vm.prank(WRITER);
        registry.anchor(1, ID, DIGEST);

        authorize(WRITER, false);
        expectUnauthorizedAnchor(WRITER);
        assertAnchor(ID, 1, DIGEST);

        authorize(NEW_WRITER, true);
        bytes32 nextID = bytes32(uint256(ID) + 1);
        vm.prank(NEW_WRITER);
        registry.anchor(1, nextID, DIGEST);
        assertAnchor(nextID, 1, DIGEST);
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.CommitmentExists.selector, ID));
        vm.prank(NEW_WRITER);
        registry.anchor(1, ID, DIGEST);
    }

    function testRejectedVersionsAndImmutableReplay() public {
        authorize(WRITER, true);
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.UnsupportedVersion.selector, uint8(0)));
        vm.prank(WRITER);
        registry.anchor(0, ID, DIGEST);
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.UnsupportedVersion.selector, uint8(2)));
        vm.prank(WRITER);
        registry.anchor(2, ID, DIGEST);
        assertAnchor(ID, 0, bytes32(0));

        vm.prank(WRITER);
        registry.anchor(1, ID, DIGEST);
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.CommitmentExists.selector, ID));
        vm.prank(WRITER);
        registry.anchor(1, ID, DIGEST);
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.CommitmentExists.selector, ID));
        vm.prank(WRITER);
        registry.anchor(1, ID, bytes32(uint256(DIGEST) + 1));
        assertAnchor(ID, 1, DIGEST);
    }

    function testZeroOpaqueValuesStillReserveTheirId() public {
        authorize(WRITER, true);
        vm.prank(WRITER);
        registry.anchor(1, bytes32(0), bytes32(0));
        assertAnchor(bytes32(0), 1, bytes32(0));
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.CommitmentExists.selector, bytes32(0)));
        vm.prank(WRITER);
        registry.anchor(1, bytes32(0), DIGEST);
    }

    function testAdministrationTransferAndRoleSeparation() public {
        authorize(WRITER, true);
        expectUnauthorizedAdministrator(OUTSIDER);
        registry.setWriter(NEW_WRITER, true);
        expectUnauthorizedAdministrator(WRITER);
        registry.setWriter(WRITER, false);
        expectUnauthorizedAdministrator(WRITER);
        registry.nominateAdministrator(WRITER);

        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.InvalidRoleAccount.selector, ADMIN));
        authorize(ADMIN, true);
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.InvalidRoleAccount.selector, WRITER));
        vm.prank(ADMIN);
        registry.nominateAdministrator(WRITER);

        vm.prank(ADMIN);
        registry.nominateAdministrator(SUCCESSOR);
        require(registry.administrator() == ADMIN, "transferred before acceptance");
        require(registry.pendingAdministrator() == SUCCESSOR, "wrong nominee");
        expectUnauthorizedAdministrator(SUCCESSOR);
        registry.setWriter(NEW_WRITER, true);
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.InvalidRoleAccount.selector, SUCCESSOR));
        authorize(SUCCESSOR, true);
        expectUnauthorizedSuccessor(OUTSIDER);

        vm.prank(ADMIN);
        registry.nominateAdministrator(address(0));
        expectUnauthorizedSuccessor(SUCCESSOR);
        vm.prank(ADMIN);
        registry.nominateAdministrator(SUCCESSOR);
        vm.prank(SUCCESSOR);
        registry.acceptAdministration();

        require(registry.administrator() == SUCCESSOR, "wrong administrator after transfer");
        require(registry.pendingAdministrator() == address(0), "nomination was not cleared");
        expectUnauthorizedSuccessor(SUCCESSOR);
        expectUnauthorizedAdministrator(ADMIN);
        registry.setWriter(NEW_WRITER, true);
        vm.prank(SUCCESSOR);
        registry.setWriter(WRITER, false);
        expectUnauthorizedAnchor(WRITER);
        expectUnauthorizedAnchor(SUCCESSOR);
    }

    /// SEC05 #62: no address outside the role set can anchor or change roles, whatever it passes.
    function testFuzzUnauthorizedCallersCannotAnchorOrChangeRoles(address caller, uint8 version, bytes32 id, bytes32 digest)
        public
    {
        vm.assume(caller != ADMIN && caller != WRITER);
        authorize(WRITER, true);
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.UnauthorizedWriter.selector, caller));
        vm.prank(caller);
        registry.anchor(version, id, digest);
        expectUnauthorizedAdministrator(caller);
        registry.setWriter(caller, true);
        expectUnauthorizedAdministrator(caller);
        registry.nominateAdministrator(caller);
        require(!registry.authorizedWriters(caller), "outsider became a writer");
        require(registry.administrator() == ADMIN && registry.pendingAdministrator() == address(0), "roles changed");
        assertAnchor(id, 0, bytes32(0));
    }

    /// SEC05 #62: revoking and re-authorizing a writer never lets it replace or shadow a prior anchor.
    function testReauthorizedWriterCannotOverwriteAnExistingAnchor() public {
        authorize(WRITER, true);
        vm.prank(WRITER);
        registry.anchor(1, ID, DIGEST);
        authorize(WRITER, false);
        expectUnauthorizedAnchor(WRITER);
        authorize(WRITER, true);
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.CommitmentExists.selector, ID));
        vm.prank(WRITER);
        registry.anchor(1, ID, bytes32(uint256(DIGEST) + 1));
        assertAnchor(ID, 1, DIGEST);
    }

    function testRejectsInvalidDeploymentAndWriteDomains() public {
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.InvalidRoleAccount.selector, address(0)));
        new AuditCommitmentRegistry(address(0));

        vm.chainId(0);
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.UnsupportedChainId.selector, uint256(0)));
        new AuditCommitmentRegistry(ADMIN);

        vm.chainId(type(uint64).max);
        registry = new AuditCommitmentRegistry(ADMIN);
        authorize(WRITER, true);
        vm.prank(WRITER);
        registry.anchor(1, ID, DIGEST);
        assertAnchor(ID, 1, DIGEST);

        vm.chainId(0);
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.UnsupportedChainId.selector, uint256(0)));
        vm.prank(WRITER);
        registry.anchor(1, bytes32(uint256(ID) + 1), DIGEST);
    }

    function parseHex(string memory value) private pure returns (bytes memory) {
        return vm.parseBytes(string.concat("0x", value));
    }

    function authorize(address writer, bool authorized) private {
        vm.prank(ADMIN);
        registry.setWriter(writer, authorized);
    }

    function assertAnchor(bytes32 id, uint8 version, bytes32 digest) private view {
        (uint8 foundVersion, bytes32 foundDigest) = registry.anchors(id);
        require(foundVersion == version && foundDigest == digest, "wrong stored anchor");
    }

    function expectUnauthorizedAnchor(address caller) private {
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.UnauthorizedWriter.selector, caller));
        vm.prank(caller);
        registry.anchor(1, ID, DIGEST);
    }

    function expectUnauthorizedAdministrator(address caller) private {
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.UnauthorizedAdministrator.selector, caller));
        vm.prank(caller);
    }

    function expectUnauthorizedSuccessor(address caller) private {
        vm.expectRevert(abi.encodeWithSelector(AuditCommitmentRegistry.UnauthorizedSuccessor.selector, caller));
        vm.prank(caller);
        registry.acceptAdministration();
    }
}
