use super::{TlsDescBinding, TlsDescRequest, TlsModule, TlsResolver};
use crate::{
    ByteRepr, RelocReason, Result,
    arch::TlsDescRelocation,
    elf::{ElfLayout, ElfRelEntry, ElfRelType, ElfWord},
    image::Module,
    memory::{ImageMemoryExt, RegionAccess, VmAddr},
    observer::RelocationObserver,
    relocation::{BindingEffect, DynamicRelocator, RelocOutcome, RelocationArch},
};

enum TlsSymbol {
    Local,
    Defined {
        offset: usize,
        module: TlsModule,
        effect: BindingEffect,
    },
    UndefinedWeak,
}

impl<'find, D, Arch, R, Tls, Obs> DynamicRelocator<'find, D, Arch, R, Tls, Obs>
where
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch>,
    Obs: RelocationObserver<Arch> + ?Sized,
    <Arch::Layout as ElfLayout>::Word: ByteRepr,
{
    #[inline]
    fn tls_symbol(&self, index: usize) -> core::result::Result<TlsSymbol, RelocReason> {
        if index == 0 {
            return Ok(TlsSymbol::Local);
        }
        let symbol = self.symbols.entry(index);
        let symdef = self
            .resolver
            .find(&symbol)
            .ok_or(RelocReason::UnknownSymbol)?;
        let Some((symbol, source)) = symdef.definition(&**self.core) else {
            return Ok(TlsSymbol::UndefinedWeak);
        };
        Ok(TlsSymbol::Defined {
            offset: symbol.st_value(),
            module: source.tls().ok_or(RelocReason::MissingTlsModuleId)?.clone(),
            effect: symdef.effect(&**self.core),
        })
    }

    pub(crate) fn apply_tls(
        &mut self,
        rel: &ElfRelType<Arch>,
        place: VmAddr,
    ) -> Result<RelocOutcome> {
        let kind = rel.r_type();
        let index = rel.r_symbol();
        let addend = unsafe { rel.read_addend(self.core.segments(), place)? };
        let descriptor = Arch::tlsdesc_relocation(kind);
        let key = (index, addend);
        if let Some(part) = descriptor
            && part != TlsDescRelocation::Pair
            && let Some(&desc) = self.split_tlsdesc.get(&key)
        {
            self.write_tlsdesc(place, part, desc)?;
            return Ok(RelocOutcome::Applied);
        }

        let (module, offset, effect) = match self.tls_symbol(index) {
            Ok(TlsSymbol::Local) => (self.core.tls().cloned(), 0, BindingEffect::default()),
            Ok(TlsSymbol::Defined {
                module,
                offset,
                effect,
            }) => (Some(module), offset, effect),
            Ok(TlsSymbol::UndefinedWeak) => {
                // Ordinary weak relocations leave the slot untouched.
                if let Some(part) = descriptor {
                    let request = TlsDescRequest::UndefinedWeak {
                        addend: addend as usize,
                    };
                    self.bind_tlsdesc(place, part, key, request)?;
                }
                return Ok(RelocOutcome::Applied);
            }
            Err(reason) => return Ok(RelocOutcome::Unhandled(reason)),
        };
        let offset = offset.wrapping_add_signed(addend);
        if let Some(part) = descriptor {
            let Some(module) = module else {
                return Ok(RelocOutcome::Unhandled(RelocReason::MissingTlsModuleId));
            };
            self.bind_tlsdesc(place, part, key, TlsDescRequest::Defined { module, offset })?;
        } else if Arch::DTPOFF == Some(kind) {
            self.write_word(place, offset.wrapping_sub(Arch::TLS_DTV_OFFSET))?;
        } else if Arch::TPOFF == Some(kind) {
            let Some(tp) = module.as_ref().and_then(TlsModule::tp_offset) else {
                return Ok(RelocOutcome::Unhandled(RelocReason::MissingTlsTpOffset));
            };
            self.write_word(place, offset.wrapping_add_signed(tp.get()))?;
        } else if Arch::DTPMOD == Some(kind) {
            let Some(module) = module else {
                return Ok(RelocOutcome::Unhandled(RelocReason::MissingTlsModuleId));
            };
            self.write_word(place, module.mod_id().get())?;
        } else {
            unreachable!("apply_tls called with a non-TLS relocation");
        }
        self.bindings.record(&self.core.state, effect);
        Ok(RelocOutcome::Applied)
    }

    fn bind_tlsdesc(
        &mut self,
        place: VmAddr,
        part: TlsDescRelocation,
        key: (usize, isize),
        request: TlsDescRequest,
    ) -> Result<()> {
        let (desc, state) = self.core.tls_resolver().bind_tlsdesc(request)?.into_parts();
        self.write_tlsdesc(place, part, desc)?;
        self.core.retain_tls_descriptor(state);
        if part != TlsDescRelocation::Pair {
            self.split_tlsdesc.insert(key, desc);
        }
        Ok(())
    }

    fn write_tlsdesc(
        &self,
        place: VmAddr,
        part: TlsDescRelocation,
        desc: TlsDescBinding,
    ) -> Result<()> {
        match part {
            TlsDescRelocation::Pair => {
                type Word<A> = <<A as RelocationArch>::Layout as ElfLayout>::Word;
                let pair = [desc.resolver().get(), desc.arg()].map(Word::<Arch>::from_usize);
                unsafe { self.core.segments().write_value(place, pair) }
            }
            TlsDescRelocation::Resolver => self.write_word(place, desc.resolver().get()),
            TlsDescRelocation::Argument => self.write_word(place, desc.arg()),
        }
    }
}
