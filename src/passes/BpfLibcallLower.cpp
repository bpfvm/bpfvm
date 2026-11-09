//===- BpfLibcallLower.cpp - intrinsic -> libcall 改写 --------------------===//
//
// BPF 后端在 ISel 阶段拒绝一批 LLVM intrinsic，报 "A call to built-in
// function 'memcpy' is not supported" 等。-fno-builtin 只阻止"把 libc 调用
// 变 builtin"，不阻止"把结构体拷贝/数学优化变 intrinsic"——C++ 的隐式拷贝
// （构造/赋值、vector realloc、string 拼接）大量生成 memcpy/memmove/memset
// intrinsic；优化器也会把 floor/ceil 等库调用折叠回同名 intrinsic。这些都会被
// BPF 后端 ISel 拒绝，是 STL/浮点可用的主要阻塞点之一。
//
// 本 pass 在 IR 层把这些 intrinsic 替换成对 musl 提供的普通函数的 call（BPF
// 后端正常选 call 指令）。统一处理两类"后端拒收、但 libc/libm 有纯 C 实现"的
// intrinsic：
//   内存：@llvm.memcpy/memmove/memset -> call memcpy/memmove/memset
//   数学：@llvm.floor/ceil/trunc/round -> call floor/ceil/trunc/round（+f）
//         （musl src/math/*.c 纯 C 实现，后端能编译；源码直接调 floor() 本就是
//          合法普通 call，后端能选 call，无需本 pass 介入
//   控制：@llvm.trap -> call abort（libc++ new.cpp 等会调 abort() 被 builtin 化）
//
// 时机：registerOptimizerLastEPCallback（-O1+）/ registerPipelineStartEPCallback
// （-O0 兜底）。必须在 CodeGen 之前（ISel 才会拒绝 intrinsic），但尽量晚跑让
// 优化器有机会把小尺寸 intrinsic 内联消除（避免不必要的 call）。对动态长度
// intrinsic 优化器无法消除，本 pass 兜底改写。
//
// 用法：clang -target bpf -fpass-plugin=libBpfLibcallLower.so ...
//
//===----------------------------------------------------------------------===//

#include "llvm/ADT/APInt.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstrTypes.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Type.h"
#include "llvm/IR/Value.h"
#include "llvm/Passes/OptimizationLevel.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"

using namespace llvm;

namespace {

// 把单参数数学 intrinsic（floor/ceil/trunc/round）lower 成对 musl libm 函数的
// 普通 call。单精度加 'f' 后缀（musl 约定：floorf/ceilf/...）。参数类型取返回
// 类型——这四个函数都是 (T)->T 单参，Args 全部同 Ty。
static Value *emitLibmCall(IRBuilder<> &B, const char *baseName, Type *Ty,
                           ArrayRef<Value *> Args) {
    std::string Name = Ty->isFloatTy() ? std::string(baseName) + "f" : baseName;
    Module &M = *B.GetInsertBlock()->getModule();
    FunctionType *FTy = FunctionType::get(Ty, SmallVector<Type *, 2>(Args.size(), Ty), false);
    FunctionCallee FC = M.getOrInsertFunction(Name, FTy);
    return B.CreateCall(FC, Args);
}

// __builtin_{add,sub,mul}_overflow 生成的 llvm.{u,s}{add,sub,mul}.with.overflow
// intrinsic：BPF ISel 对其做 widen，mul 变 i128 乘（__multi3）直接崩。展开成
// 纯 64 位等价 IR：
//   i64 add/sub：符号位异或技巧（结果符号相对操作数翻转即溢出）。
//   i64 mul：商回代判溢出；除法的 poison 分支（b=0、INT_MIN/-1）用 select 屏蔽
//           —— select 未选中臂的 poison 不传播。
//   <64 位：sext/zext 到 i64 运算（i32 乘积最大 2^62，i64 必容纳），再按类型
//           上下界检查。bitcast-free，与 SoftFp 的 i128 通道互不干扰。
static bool isOverflowIntrinsic(Intrinsic::ID ID) {
    switch (ID) {
    case Intrinsic::uadd_with_overflow:
    case Intrinsic::sadd_with_overflow:
    case Intrinsic::usub_with_overflow:
    case Intrinsic::ssub_with_overflow:
    case Intrinsic::umul_with_overflow:
    case Intrinsic::smul_with_overflow:
        return true;
    default:
        return false;
    }
}

static Value *lowerOverflowCall(IntrinsicInst *II) {
    const Intrinsic::ID id = II->getIntrinsicID();
    const bool isSigned = (id == Intrinsic::sadd_with_overflow ||
                           id == Intrinsic::ssub_with_overflow ||
                           id == Intrinsic::smul_with_overflow);
    const unsigned opcode = (id == Intrinsic::uadd_with_overflow ||
                             id == Intrinsic::sadd_with_overflow)
                                ? Instruction::Add
                          : (id == Intrinsic::usub_with_overflow ||
                             id == Intrinsic::ssub_with_overflow)
                                ? Instruction::Sub
                                : Instruction::Mul;

    IntegerType *Ty = cast<IntegerType>(II->getType()->getStructElementType(0));
    const unsigned BW = Ty->getBitWidth();
    assert(BW <= 64 && "with.overflow i128 未支持");
    IRBuilder<> B(II);
    IntegerType *I64 = B.getInt64Ty();
    Value *a = II->getArgOperand(0), *b = II->getArgOperand(1);
    Value *res, *of;

    if (BW < 64) {
        Value *ea = isSigned ? B.CreateSExt(a, I64) : B.CreateZExt(a, I64);
        Value *eb = isSigned ? B.CreateSExt(b, I64) : B.CreateZExt(b, I64);
        Value *p = opcode == Instruction::Add   ? B.CreateAdd(ea, eb)
                   : opcode == Instruction::Sub ? B.CreateSub(ea, eb)
                                                : B.CreateMul(ea, eb);
        // 溢出 = p 落在 T 经扩宽后的可表示区间外
        Value *bound = isSigned
                           ? B.CreateICmpSLT(p, ConstantInt::get(
                                 I64, APInt::getSignedMinValue(BW).sext(64)))
                           : B.CreateICmpUGT(p, ConstantInt::get(
                                 I64, APInt::getMaxValue(BW).zext(64)));
        of = isSigned
                 ? B.CreateOr(bound,
                              B.CreateICmpSGT(p, ConstantInt::get(
                                  I64, APInt::getSignedMaxValue(BW).sext(64))))
                 : bound;
        res = B.CreateTrunc(p, Ty);
    } else if (opcode == Instruction::Add || opcode == Instruction::Sub) {
        res = opcode == Instruction::Add ? B.CreateAdd(a, b) : B.CreateSub(a, b);
        if (opcode == Instruction::Add) {
            if (isSigned) {
                // 溢出当且仅当结果符号与两操作数不同
                Value *xar = B.CreateXor(a, res), *xbr = B.CreateXor(b, res);
                of = B.CreateICmpSLT(B.CreateAnd(xar, xbr), ConstantInt::get(I64, 0));
            } else {
                // 回绕当且仅当结果小于任一操作数
                of = B.CreateICmpULT(res, a);
            }
        } else {
            if (isSigned) {
                // 溢出当且仅当操作数异号且结果符号与被减数不同
                Value *xab = B.CreateXor(a, b), *xar = B.CreateXor(a, res);
                of = B.CreateICmpSLT(B.CreateAnd(xab, xar), ConstantInt::get(I64, 0));
            } else {
                // 借位当且仅当结果大于被减数
                of = B.CreateICmpUGT(res, a);
            }
        }
    } else {
        // mul：商回代 res/b == a 当且仅当未溢出
        ConstantInt *Zero = ConstantInt::get(I64, 0);
        Value *isZero = B.CreateICmpEQ(b, Zero);
        res = B.CreateMul(a, b);
        Value *ofV;
        if (isSigned) {
            ConstantInt *MinS = cast<ConstantInt>(ConstantInt::get(
                I64, APInt::getSignedMinValue(64)));
            ConstantInt *AllOnes = ConstantInt::get(I64, -1, true);
            Value *min1 = B.CreateAnd(B.CreateICmpEQ(a, MinS),
                                      B.CreateICmpEQ(b, AllOnes));
            // q 仅在 b != 0 且非 INT_MIN * -1 时被选中，无 poison 逃逸
            Value *q = B.CreateSDiv(res, b);
            Value *qs = B.CreateSelect(min1, res, q);
            ofV = B.CreateSelect(
                min1, ConstantInt::getTrue(B.getContext()),
                B.CreateICmpNE(qs, a));
        } else {
            Value *q = B.CreateUDiv(res, b);
            Value *qs = B.CreateSelect(isZero, res, q);
            ofV = B.CreateICmpNE(qs, a);
        }
        of = B.CreateSelect(isZero, ConstantInt::getFalse(B.getContext()), ofV);
    }

    StructType *STy = cast<StructType>(II->getType());
    Value *agg = PoisonValue::get(STy);
    agg = B.CreateInsertValue(agg, res, 0);
    agg = B.CreateInsertValue(agg, of, 1);
    return agg;
}

struct BpfLibcallLowerPass : public PassInfoMixin<BpfLibcallLowerPass> {
    PreservedAnalyses run(Function &F, FunctionAnalysisManager &) {
        if (F.isDeclaration())
            return PreservedAnalyses::all();

        Module &M = *F.getParent();
        LLVMContext &Ctx = M.getContext();
        Type *I64 = Type::getInt64Ty(Ctx);
        Type *I32 = Type::getInt32Ty(Ctx);
        Type *Ptr = PointerType::get(Ctx, 0);

        // 获取或声明对应 libc 函数（musl 提供）。memcpy/memmove/memset 按标准语义：
        //   void *memcpy(void *, const void *, size_t)
        //   void *memset(void *, int, size_t)
        auto get_callee = [&](const char *name, FunctionType *fty) -> FunctionCallee {
            return M.getOrInsertFunction(name, fty);
        };
        FunctionType *MemCpyTy = FunctionType::get(Ptr, {Ptr, Ptr, I64}, false);
        FunctionType *MemSetTy = FunctionType::get(Ptr, {Ptr, I32, I64}, false);
        FunctionType *AbortTy = FunctionType::get(Type::getVoidTy(Ctx), {}, false);

        bool Changed = false;
        SmallVector<IntrinsicInst *, 16> ToRewrite;
        for (BasicBlock &BB : F) {
            for (Instruction &I : BB) {
                auto *II = dyn_cast<IntrinsicInst>(&I);
                if (!II) continue;
                switch (II->getIntrinsicID()) {
                case Intrinsic::memcpy:
                case Intrinsic::memmove:
                case Intrinsic::memset:
                case Intrinsic::trap:
                case Intrinsic::floor:
                case Intrinsic::ceil:
                case Intrinsic::trunc:
                case Intrinsic::round:
                    ToRewrite.push_back(II);
                    break;
                default:
                    if (isOverflowIntrinsic(II->getIntrinsicID()))
                        ToRewrite.push_back(II);
                    break;
                }
            }
        }

        for (IntrinsicInst *II : ToRewrite) {
            IRBuilder<> B(II);
            Intrinsic::ID ID = II->getIntrinsicID();

            if (ID == Intrinsic::memcpy || ID == Intrinsic::memmove) {
                // @llvm.memcpy/memmove(dst ptr, src ptr, len i64, isvolatile i1)
                Value *Dst = II->getArgOperand(0);
                Value *Src = II->getArgOperand(1);
                Value *Len = II->getArgOperand(2);
                const char *name = (ID == Intrinsic::memcpy) ? "memcpy" : "memmove";
                FunctionCallee FC = get_callee(name, MemCpyTy);
                // 确保参数类型匹配（指针 addrspace、整数宽度）。
                if (Dst->getType() != Ptr) Dst = B.CreatePointerCast(Dst, Ptr);
                if (Src->getType() != Ptr) Src = B.CreatePointerCast(Src, Ptr);
                if (Len->getType() != I64) Len = B.CreateZExtOrTrunc(Len, I64);
                B.CreateCall(FC, {Dst, Src, Len});
            } else if (ID == Intrinsic::memset) {
                // @llvm.memset(dst ptr, val i8, len i64, isvolatile i1)
                Value *Dst = II->getArgOperand(0);
                Value *Val = II->getArgOperand(1);
                Value *Len = II->getArgOperand(2);
                FunctionCallee FC = get_callee("memset", MemSetTy);
                if (Dst->getType() != Ptr) Dst = B.CreatePointerCast(Dst, Ptr);
                // memset 的 val 是 int，从 i8 zext 到 i32。
                if (Val->getType() != I32) Val = B.CreateZExtOrTrunc(Val, I32);
                if (Len->getType() != I64) Len = B.CreateZExtOrTrunc(Len, I64);
                B.CreateCall(FC, {Dst, Val, Len});
            } else if (isOverflowIntrinsic(ID)) {
                Value *agg = lowerOverflowCall(II);
                II->replaceAllUsesWith(agg);
            } else if (ID == Intrinsic::trap) {
                // @llvm.trap -> call abort()（libc++ new.cpp 等会调 abort() 被 builtin 化）。
                FunctionCallee FC = get_callee("abort", AbortTy);
                B.CreateCall(FC);
            } else {
                // floor/ceil/trunc/round：单参 (T)->T 数学 intrinsic -> musl libm call。
                // 与上面 void 返回的 memcpy/memset/trap 不同，这些有返回值使用者，
                // 必须 replaceAllUsesWith 再删除。
                const char *name = nullptr;
                switch (ID) {
                case Intrinsic::floor: name = "floor"; break;
                case Intrinsic::ceil:  name = "ceil";  break;
                case Intrinsic::trunc: name = "trunc"; break;
                case Intrinsic::round: name = "round"; break;
                default: break;
                }
                Value *Call = emitLibmCall(B, name, II->getType(), {II->getArgOperand(0)});
                II->replaceAllUsesWith(Call);
            }
            II->eraseFromParent();
            Changed = true;
        }

        return Changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
    }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo
llvmGetPassPluginInfo() {
    return {LLVM_PLUGIN_API_VERSION, "BpfLibcallLower", LLVM_VERSION_STRING,
            [](PassBuilder &PB) {
                auto addPass = [](ModulePassManager &MPM) {
                    FunctionPassManager FPM;
                    FPM.addPass(BpfLibcallLowerPass());
                    MPM.addPass(createModuleToFunctionPassAdaptor(std::move(FPM)));
                };
                PB.registerOptimizerLastEPCallback(
#if LLVM_VERSION_MAJOR >= 21
                    [addPass](ModulePassManager &MPM, OptimizationLevel, ThinOrFullLTOPhase) {
#else
                    [addPass](ModulePassManager &MPM, OptimizationLevel) {
#endif
                        addPass(MPM);
                    });
                PB.registerPipelineStartEPCallback(
                    [addPass](ModulePassManager &MPM, OptimizationLevel OL) {
                        if (OL == OptimizationLevel::O0)
                            addPass(MPM);
                    });
            }};
}
