// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

/// @notice Append-only registry for CHAIN07 v1 opaque audit commitments.
contract AuditCommitmentRegistry {
    error UnsupportedChainId(uint256 chainId);
    error UnsupportedVersion(uint8 version);
    error CommitmentExists(bytes32 id);
    error UnauthorizedAdministrator(address caller);
    error UnauthorizedWriter(address caller);
    error UnauthorizedSuccessor(address caller);
    error InvalidRoleAccount(address account);

    event Anchored(uint8 version, bytes32 indexed id, bytes32 commitment);
    event WriterAuthorizationChanged(address indexed writer, bool authorized);
    event AdministratorTransferStarted(address indexed administrator, address indexed pendingAdministrator);
    event AdministratorTransferred(address indexed previousAdministrator, address indexed administrator);

    struct Anchor {
        uint8 version;
        bytes32 commitment;
    }

    address public administrator;
    address public pendingAdministrator;
    mapping(address writer => bool authorized) public authorizedWriters;
    /// @notice An absent ID returns version 0 and a zero commitment.
    mapping(bytes32 id => Anchor entry) public anchors;

    modifier onSupportedChain() {
        if (block.chainid == 0 || block.chainid > type(uint64).max) {
            revert UnsupportedChainId(block.chainid);
        }
        _;
    }

    modifier onlyAdministrator() {
        if (msg.sender != administrator) revert UnauthorizedAdministrator(msg.sender);
        _;
    }

    constructor(address initialAdministrator) onSupportedChain {
        if (initialAdministrator == address(0) || initialAdministrator == address(this)) {
            revert InvalidRoleAccount(initialAdministrator);
        }
        administrator = initialAdministrator;
        emit AdministratorTransferred(address(0), initialAdministrator);
    }

    function setWriter(address writer, bool authorized) external onlyAdministrator onSupportedChain {
        if (
            writer == address(0) || writer == address(this) || writer == administrator || writer == pendingAdministrator
        ) revert InvalidRoleAccount(writer);

        authorizedWriters[writer] = authorized;
        emit WriterAuthorizationChanged(writer, authorized);
    }

    /// @notice Nominate a successor, or supply the zero address to cancel the nomination.
    function nominateAdministrator(address successor) external onlyAdministrator onSupportedChain {
        if (successor == administrator || successor == address(this) || authorizedWriters[successor]) {
            revert InvalidRoleAccount(successor);
        }
        pendingAdministrator = successor;
        emit AdministratorTransferStarted(administrator, successor);
    }

    function acceptAdministration() external onSupportedChain {
        address successor = pendingAdministrator;
        if (successor == address(0) || msg.sender != successor) revert UnauthorizedSuccessor(msg.sender);
        address previous = administrator;
        administrator = msg.sender;
        pendingAdministrator = address(0);
        emit AdministratorTransferred(previous, msg.sender);
    }

    /// @notice Register the opaque, domain-bound C digest computed by the authorized writer.
    function anchor(uint8 version, bytes32 id, bytes32 commitment) external onSupportedChain {
        if (!authorizedWriters[msg.sender]) revert UnauthorizedWriter(msg.sender);
        if (version != 1) revert UnsupportedVersion(version);
        if (anchors[id].version != 0) revert CommitmentExists(id);

        anchors[id] = Anchor(version, commitment);
        emit Anchored(version, id, commitment);
    }
}
