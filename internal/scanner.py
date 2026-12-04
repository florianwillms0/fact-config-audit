from pathlib import PurePosixPath


def is_ssh_config(
    virtual_file_path: dict[str, list[str]],
) -> bool:

    for paths in virtual_file_path.values():
        for path in paths:
            original_path = path.rsplit('|', 1)[-1]

            filename = PurePosixPath(original_path).name

            if filename == 'sshd_config':
                return True
    return False
