use pinocchio::{
    account::AccountView, address::Address, error::ProgramError, program_entrypoint, ProgramResult,
};

program_entrypoint!(process_instruction);

fn process_instruction(
    _program_id: &Address,
    _accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    crate::processor::run(instruction_data).map_err(ProgramError::Custom)
}
